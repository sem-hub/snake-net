// Package stream provides stream cipher encryption and decryption engines.
package stream

import (
	"crypto/cipher"
	"crypto/rand"
	"errors"

	"github.com/sem-hub/snake-net/internal/configs"
	"github.com/sem-hub/snake-net/internal/crypt/engines"
)

type StreamEngine struct {
	engines.EngineData
	blockSize        int
	encryptedBuffers chan []byte
}

func NewStreamEngine(name string, blockSize int) *StreamEngine {
	engine := StreamEngine{}
	engine.EngineData = *engines.NewEngineData(name, "stream")
	engine.Logger = configs.GetLogger("crypt")
	engine.blockSize = blockSize
	engine.encryptedBuffers = make(chan []byte, 16)
	return &engine
}

func (e *StreamEngine) StreamEncrypt(newStream func([]byte) (cipher.Stream, error), data []byte) ([]byte, error) {
	if e.Logger.TraceEnabled() {
		e.Logger.Trace("Encrypt stream", "datalen", len(data))
	}

	bufOut := e.acquireEncryptedBuffer(len(data) + e.blockSize)
	iv := bufOut[:e.blockSize]
	_, _ = rand.Read(iv)
	stream, err := newStream(iv)
	if err != nil {
		return nil, err
	}

	stream.XORKeyStream(bufOut[e.blockSize:], data)
	if e.Logger.TraceEnabled() {
		e.Logger.Trace("Encrypt stream", "encryptedlen", len(bufOut))
	}
	return bufOut, nil
}

func (e *StreamEngine) acquireEncryptedBuffer(size int) []byte {
	select {
	case buf := <-e.encryptedBuffers:
		if cap(buf) >= size {
			return buf[:size]
		}
	default:
	}
	return make([]byte, size)
}

func (e *StreamEngine) ReleaseEncryptedBuffer(buf []byte) {
	select {
	case e.encryptedBuffers <- buf[:0]:
	default:
	}
}

func (e *StreamEngine) StreamDecrypt(newStream func([]byte) (cipher.Stream, error), data []byte) ([]byte, error) {
	if e.Logger.TraceEnabled() {
		e.Logger.Trace("Decrypt stream", "datalen", len(data))
	}

	if len(data) < e.blockSize {
		return nil, errors.New("data is too short")
	}
	iv := data[:e.blockSize]
	stream, err := newStream(iv)
	if err != nil {
		return nil, err
	}
	bufOut := data[e.blockSize:]
	stream.XORKeyStream(bufOut, bufOut)
	if e.Logger.TraceEnabled() {
		e.Logger.Trace("Decrypt stream", "decryptedlen", len(bufOut))
	}
	return bufOut, nil
}

func (e *StreamEngine) GetOverhead() int {
	return e.blockSize // IV size
}
