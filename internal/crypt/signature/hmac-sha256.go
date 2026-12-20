//go:build hmac_sha256

package signature

import (
	"crypto/hmac"
	"crypto/sha256"
	"hash"
	"sync"
)

func init() {
	RegisterSignatureEngine("hmac-sha256", func(sharedSecret []byte) SignatureInterface {
		return NewSignatureHMACSHA256(sharedSecret)
	})
}

type SignatureHMACSHA256 struct {
	Signature
	hashPool sync.Pool
}

func NewSignatureHMACSHA256(secret []byte) *SignatureHMACSHA256 {
	sig := &SignatureHMACSHA256{
		Signature: *NewSignature(secret, "hmac-sha256"),
	}
	sig.hashPool.New = func() any {
		return hmac.New(sha256.New, sig.sharedSecret)
	}
	return sig
}

func (s *SignatureHMACSHA256) GetName() string {
	return s.name
}

func (s *SignatureHMACSHA256) SignLen() uint16 {
	return 32
}

func (s *SignatureHMACSHA256) Verify(msg []byte, sig []byte) bool {
	if s.Logger.DebugEnabled() {
		s.Logger.Debug("Verify", "msg len", len(msg), "siglen", len(sig))
	}
	mac := s.hashPool.Get().(hash.Hash)
	mac.Reset()
	mac.Write(msg)
	var expected [sha256.Size]byte
	mac.Sum(expected[:0])
	s.hashPool.Put(mac)
	return hmac.Equal(sig, expected[:])
}

func (s *SignatureHMACSHA256) Sign(msg []byte) []byte {
	return s.SignAppend(nil, msg)
}

func (s *SignatureHMACSHA256) SignAppend(dst, msg []byte) []byte {
	if s.Logger.DebugEnabled() {
		s.Logger.Debug("Sign", "msglen", len(msg))
	}
	mac := s.hashPool.Get().(hash.Hash)
	mac.Reset()
	mac.Write(msg)
	result := mac.Sum(dst)
	s.hashPool.Put(mac)
	return result
}
