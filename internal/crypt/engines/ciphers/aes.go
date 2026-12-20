package ciphers

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"

	"github.com/sem-hub/snake-net/internal/crypt/engines"
)

func init() {
	engines.RegisterEngine("aes", func(sharedSecret []byte, keySize int, mode string) (engines.CryptoEngine, error) {
		return NewAesEngine(sharedSecret, keySize, mode)
	})
}

type AesEngine struct {
	modes        *Modes
	sharedSecret []byte
}

func NewAesEngine(sharedSecret []byte, size int, mode string) (*AesEngine, error) {
	engine := AesEngine{}

	allowedKeySizes := []int{128, 192, 256}
	if size == 0 {
		size = 256
	}
	keySize := size / 8
	if len(sharedSecret) < keySize {
		return nil, errors.New("shared secret is too short")
	}
	engine.sharedSecret = make([]byte, keySize)
	copy(engine.sharedSecret, sharedSecret[:keySize])
	var err error
	engine.modes, err = NewModes("aes", mode, size, allowedKeySizes, sharedSecret,
		engine.NewCipher, engine.BlockSize)
	if err != nil {
		return nil, err
	}
	return &engine, nil
}

func (e *AesEngine) GetKeySizes() []int {
	return e.modes.GetKeySizes()
}

func (e *AesEngine) GetName() string {
	return e.modes.GetName()
}

func (e *AesEngine) GetType() string {
	return e.modes.GetType()
}

func (e *AesEngine) BlockSize() int {
	return aes.BlockSize
}

func (e *AesEngine) NewCipher() (cipher.Block, error) {
	return aes.NewCipher(e.sharedSecret)
}

func (e *AesEngine) Encrypt(data []byte) ([]byte, error) {
	return e.modes.Encrypt(data)
}

func (e *AesEngine) ReleaseEncryptedBuffer(buf []byte) {
	e.modes.ReleaseEncryptedBuffer(buf)
}

func (e *AesEngine) Decrypt(data []byte) ([]byte, error) {
	return e.modes.Decrypt(data)
}

func (e *AesEngine) GetOverhead() int {
	return e.modes.GetOverhead()
}
