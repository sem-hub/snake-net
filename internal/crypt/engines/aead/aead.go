// Package aead provides AEAD (Authenticated Encryption with Associated Data) encryption and decryption engines.
package aead

import (
	"crypto/cipher"
	"crypto/rand"
	"errors"

	"github.com/sem-hub/snake-net/internal/configs"
	"github.com/sem-hub/snake-net/internal/crypt/engines"
)

type AeadEngine struct {
	engines.EngineData
	aead             cipher.AEAD
	encryptedBuffers chan []byte
}

func NewAeadEngine(name string, aead cipher.AEAD) *AeadEngine {
	engine := AeadEngine{}
	engine.EngineData = *engines.NewEngineData(name, "aead")
	engine.Logger = configs.GetLogger("crypt")
	engine.aead = aead
	engine.encryptedBuffers = make(chan []byte, 16)
	return &engine
}

func (e *AeadEngine) Seal(data []byte) ([]byte, error) {
	return e.seal(e.aead, data)
}

func (e *AeadEngine) seal(aead cipher.AEAD, data []byte) ([]byte, error) {
	if e.Logger.TraceEnabled() {
		e.Logger.Trace("Encrypt AEAD", "datalen", len(data))
	}
	nonceSize := aead.NonceSize()
	bufOut := e.acquireEncryptedBuffer(nonceSize, nonceSize+len(data)+aead.Overhead())
	nonce := bufOut[:nonceSize]
	_, _ = rand.Read(nonce)
	bufOut = aead.Seal(bufOut, nonce, data, nil)

	if e.Logger.TraceEnabled() {
		e.Logger.Trace("Encrypt AEAD", "encryptedlen", len(bufOut), "noncelen", len(nonce))
	}
	return bufOut, nil
}

func (e *AeadEngine) acquireEncryptedBuffer(length, capacity int) []byte {
	select {
	case buf := <-e.encryptedBuffers:
		if cap(buf) >= capacity {
			return buf[:length]
		}
	default:
	}
	return make([]byte, length, capacity)
}

func (e *AeadEngine) ReleaseEncryptedBuffer(buf []byte) {
	select {
	case e.encryptedBuffers <- buf[:0]:
	default:
	}
}

func (e *AeadEngine) Open(data []byte) ([]byte, error) {
	return e.open(e.aead, data)
}

func (e *AeadEngine) open(aead cipher.AEAD, data []byte) ([]byte, error) {
	if e.Logger.TraceEnabled() {
		e.Logger.Trace("Decrypt AEAD", "datalen", len(data))
	}
	nonceSize := aead.NonceSize()
	if e.Logger.TraceEnabled() {
		e.Logger.Trace("Decrypt AEAD", "noncesize", nonceSize, "overhead", aead.Overhead())
	}
	if len(data) < nonceSize {
		return nil, errors.New("data is too short")
	}

	nonce, dataEnc := data[:nonceSize], data[nonceSize:]
	bufOut, err := aead.Open(dataEnc[:0], nonce, dataEnc, nil)
	if e.Logger.TraceEnabled() {
		e.Logger.Trace("Decrypt AEAD", "decryptedlen", len(bufOut))
	}
	return bufOut, err
}

func (e *AeadEngine) GetOverhead() int {
	return e.aead.NonceSize() + e.aead.Overhead()
}
