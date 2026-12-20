package crypt

import (
	"bytes"
	"crypto/aes"
	"testing"

	"github.com/sem-hub/snake-net/internal/configs"
)

func newHeaderSecrets(tb testing.TB) *Secrets {
	tb.Helper()
	configs.GetConfigFile()
	block, err := aes.NewCipher(bytes.Repeat([]byte{1}, aes.BlockSize))
	if err != nil {
		tb.Fatal(err)
	}
	secrets := &Secrets{block: block}
	block.Encrypt(secrets.headerKeyStream[:], secrets.iv[:])
	return secrets
}

func TestEncryptDecryptNoIVIntoRoundTrip(t *testing.T) {
	secrets := newHeaderSecrets(t)
	plaintext := []byte("123456789")
	encrypted := make([]byte, len(plaintext))
	decrypted := make([]byte, len(plaintext))

	if err := secrets.EncryptDecryptNoIVInto(encrypted, plaintext); err != nil {
		t.Fatal(err)
	}
	if err := secrets.EncryptDecryptNoIVInto(decrypted, encrypted); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("round trip mismatch: %x != %x", decrypted, plaintext)
	}
}

func TestEncryptDecryptNoIVIntoInPlace(t *testing.T) {
	secrets := newHeaderSecrets(t)
	original := []byte("123456789")
	data := append([]byte(nil), original...)

	if err := secrets.EncryptDecryptNoIVInto(data, data); err != nil {
		t.Fatal(err)
	}
	if err := secrets.EncryptDecryptNoIVInto(data, data); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, original) {
		t.Fatalf("round trip mismatch: %x != %x", data, original)
	}
}

func BenchmarkEncryptDecryptNoIVInto(b *testing.B) {
	secrets := newHeaderSecrets(b)
	var src, dst [9]byte
	b.ReportAllocs()
	for b.Loop() {
		if err := secrets.EncryptDecryptNoIVInto(dst[:], src[:]); err != nil {
			b.Fatal(err)
		}
	}
}
