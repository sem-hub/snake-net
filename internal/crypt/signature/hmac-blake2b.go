//go:build hmac_blake2b

package signature

import (
	"crypto/hmac"
	"hash"
	"sync"

	"golang.org/x/crypto/blake2b"
)

func init() {
	RegisterSignatureEngine("hmac-blake2b", func(sharedSecret []byte) SignatureInterface {
		return NewSignatureHMACBlake(sharedSecret)
	})
}

type SignatureHMACBlake struct {
	Signature
	hashPool sync.Pool
}

func NewSignatureHMACBlake(secret []byte) *SignatureHMACBlake {
	sig := &SignatureHMACBlake{
		Signature: *NewSignature(secret, "hmac-blake2b"),
	}
	sig.hashPool.New = func() any {
		hash, err := blake2b.New512(sig.sharedSecret)
		if err != nil {
			panic(err)
		}
		return hash
	}
	return sig
}

func (s *SignatureHMACBlake) GetName() string {
	return s.name
}

func (s *SignatureHMACBlake) SignLen() uint16 {
	return 64
}

func (s *SignatureHMACBlake) Verify(msg []byte, sig []byte) bool {
	if s.Logger.TraceEnabled() {
		s.Logger.Trace("Verify", "msg len", len(msg), "siglen", len(sig))
	}
	h := s.hashPool.Get().(hash.Hash)
	h.Reset()
	h.Write(msg)
	var expected [blake2b.Size]byte
	h.Sum(expected[:0])
	s.hashPool.Put(h)
	return hmac.Equal(sig, expected[:])
}

func (s *SignatureHMACBlake) Sign(msg []byte) []byte {
	return s.SignAppend(nil, msg)
}

func (s *SignatureHMACBlake) SignAppend(dst, msg []byte) []byte {
	if s.Logger.DebugEnabled() {
		s.Logger.Debug("Sign", "msglen", len(msg))
	}
	h := s.hashPool.Get().(hash.Hash)
	h.Reset()
	h.Write(msg)
	result := h.Sum(dst)
	s.hashPool.Put(h)
	return result
}
