package aead

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"testing"

	"github.com/sem-hub/snake-net/internal/configs"
)

func newTestEngine(tb testing.TB) *AeadEngine {
	tb.Helper()
	configs.GetConfigFile()
	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		tb.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		tb.Fatal(err)
	}
	return NewAeadEngine("test", aead)
}

func TestSealOpenRoundTrip(t *testing.T) {
	engine := newTestEngine(t)
	plaintext := bytes.Repeat([]byte("packet"), 200)

	encrypted, err := engine.Seal(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := engine.Open(encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatal("round trip mismatch")
	}
}

func BenchmarkSealOpen(b *testing.B) {
	engine := newTestEngine(b)
	plaintext := make([]byte, 1500)
	b.ReportAllocs()
	for b.Loop() {
		encrypted, err := engine.Seal(plaintext)
		if err != nil {
			b.Fatal(err)
		}
		_, err = engine.Open(encrypted)
		if err != nil {
			b.Fatal(err)
		}
		engine.ReleaseEncryptedBuffer(encrypted)
	}
}
