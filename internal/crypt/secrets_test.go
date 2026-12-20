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

func TestResolveCryptoDefaults(t *testing.T) {
	tests := []struct {
		name               string
		engine             string
		signature          string
		transportEncrypted bool
		wantEngine         string
		wantSignature      string
	}{
		{
			name:          "plain transport defaults",
			wantEngine:    DefaultEngine,
			wantSignature: DefaultSignatureEngine,
		},
		{
			name:               "encrypted transport disables application cipher",
			engine:             "salsa20",
			signature:          "",
			transportEncrypted: true,
			wantEngine:         "",
			wantSignature:      DefaultSignatureEngine,
		},
		{
			name:          "configured algorithms preserved",
			engine:        "aes-gcm",
			signature:     "hmac-sha256",
			wantEngine:    "aes-gcm",
			wantSignature: "hmac-sha256",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			engine, signature := ResolveCryptoDefaults(test.engine, test.signature, test.transportEncrypted)
			if engine != test.wantEngine || signature != test.wantSignature {
				t.Fatalf("ResolveCryptoDefaults() = %q, %q; want %q, %q",
					engine, signature, test.wantEngine, test.wantSignature)
			}
		})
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
