// Package block implements a block cipher engine for the snake-net project.
package block

import (
	"crypto/cipher"
	"crypto/rand"
	"errors"

	"github.com/sem-hub/snake-net/internal/configs"
	"github.com/sem-hub/snake-net/internal/crypt/engines"
)

type BlockEngine struct {
	engines.EngineData
	block            cipher.Block
	blockSize        int
	encryptedBuffers chan []byte
}

func NewBlockEngine(name string, block cipher.Block) *BlockEngine {
	engine := BlockEngine{}
	engine.EngineData = *engines.NewEngineData(name, "block")
	engine.Logger = configs.GetLogger("crypt")

	engine.block = block
	engine.blockSize = engine.block.BlockSize()
	engine.encryptedBuffers = make(chan []byte, 16)

	return &engine
}

func (e *BlockEngine) BlockEncrypt(data []byte) ([]byte, error) {
	if e.Logger.TraceEnabled() {
		e.Logger.Trace("BlockEncrypt", "datalen", len(data))
	}

	padding := e.blockSize - len(data)%e.blockSize
	bufOut := e.acquireEncryptedBuffer(len(data) + padding + e.blockSize)
	iv := bufOut[:e.blockSize]
	_, _ = rand.Read(iv)
	copy(bufOut[e.blockSize:], data)
	plain := bufOut[e.blockSize:]
	for i := len(plain) - padding; i < len(plain); i++ {
		plain[i] = byte(padding)
	}
	cipher.NewCBCEncrypter(e.block, iv).CryptBlocks(plain, plain)
	if e.Logger.TraceEnabled() {
		e.Logger.Trace("BlockEncrypt", "encryptedlen", len(bufOut))
	}
	return bufOut, nil
}

func (e *BlockEngine) acquireEncryptedBuffer(size int) []byte {
	select {
	case buf := <-e.encryptedBuffers:
		if cap(buf) >= size {
			return buf[:size]
		}
	default:
	}
	return make([]byte, size)
}

func (e *BlockEngine) ReleaseEncryptedBuffer(buf []byte) {
	select {
	case e.encryptedBuffers <- buf[:0]:
	default:
	}
}

func (e *BlockEngine) BlockDecrypt(data []byte) ([]byte, error) {
	if e.Logger.TraceEnabled() {
		e.Logger.Trace("BlockDecrypt", "datalen", len(data))
	}

	if len(data) <= e.blockSize {
		e.Logger.Error("Data too short for this cipher", "datalen", len(data), "blocksize", e.blockSize)
		return nil, errors.New("data is too short for this block cipher")
	}

	if len(data)%e.blockSize != 0 {
		return nil, errors.New("invalid block cipher length")
	}
	iv := data[:e.blockSize]
	blockCipher := cipher.NewCBCDecrypter(e.block, iv)

	bufOut := data[e.blockSize:]

	if e.Logger.TraceEnabled() {
		e.Logger.Trace("before BlockDecrypt", "buflen", len(bufOut))
	}
	blockCipher.CryptBlocks(bufOut, bufOut)
	if e.Logger.TraceEnabled() {
		e.Logger.Trace("BlockDecrypt", "decryptedlen", len(bufOut))
	}

	// Unpad
	padding := int(bufOut[len(bufOut)-1])
	if padding == 0 || padding > e.blockSize || padding > len(bufOut) {
		e.Logger.Error("Invalid padding", "padding", padding, "buflen", len(bufOut))
		return nil, errors.New("invalid padding")
	}
	return bufOut[:len(bufOut)-padding], nil
}

func (e *BlockEngine) GetOverhead() int {
	return e.blockSize * 2 // IV size + padding overhead (worst case)
}
