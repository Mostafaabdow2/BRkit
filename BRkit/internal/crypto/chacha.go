package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// Suite wraps one AEAD instance. Two suites are provided:
//
//   - xchacha20poly1305 (default): 24-byte nonces, so a random nonce is safe
//     during the handshake and a counter fits comfortably afterwards. No
//     AES hardware requirement, which matters on low-end or virtualised
//     targets where AES-NI is not exposed.
//   - aes256gcm: FIPS-aligned environments and CPUs with AES-NI, where it is
//     roughly twice as fast.
//
// The interface exists less for choice than for testability: a suite can be
// swapped in unit tests without touching protocol code.
type Suite struct {
	name string
	aead cipher.AEAD
	key  []byte
}

var ErrOpen = errors.New("crypto: authentication failed")

func NewSuite(name string, key []byte) (*Suite, error) {
	if len(key) != 32 {
		return nil, ErrKeySize
	}
	switch name {
	case "", "xchacha20poly1305":
		a, err := chacha20poly1305.NewX(key)
		if err != nil {
			return nil, err
		}
		return &Suite{name: "xchacha20poly1305", aead: a, key: key}, nil
	case "aes256gcm":
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		a, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		return &Suite{name: "aes256gcm", aead: a, key: key}, nil
	default:
		return nil, fmt.Errorf("crypto: unknown suite %q", name)
	}
}

func (s *Suite) Name() string      { return s.name }
func (s *Suite) NonceSize() int    { return s.aead.NonceSize() }
func (s *Suite) Overhead() int     { return s.aead.Overhead() }

// SealedLen is the on-the-wire length of a plaintext after sealing. The
// header carries the ciphertext length, so the sealer must know it before
// the AEAD runs - - it is deterministic: plaintext + tag.
func (s *Suite) SealedLen(n int) int { return n + s.aead.Overhead() }

func (s *Suite) Seal(nonce, plaintext, aad []byte) ([]byte, error) {
	if len(nonce) != s.aead.NonceSize() {
		return nil, fmt.Errorf("crypto: nonce must be %d bytes", s.aead.NonceSize())
	}
	return s.aead.Seal(nil, nonce, plaintext, aad), nil
}

func (s *Suite) Open(nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(nonce) != s.aead.NonceSize() {
		return nil, fmt.Errorf("crypto: nonce must be %d bytes", s.aead.NonceSize())
	}
	out, err := s.aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrOpen
	}
	return out, nil
}

// SeqNonce builds a deterministic nonce from a sequence number. Safe because
// each direction has its own key and the counter never repeats under it.
func (s *Suite) SeqNonce(seq uint64) []byte {
	n := make([]byte, s.NonceSize())
	if s.NonceSize() >= 8 {
		binary.BigEndian.PutUint64(n[len(n)-8:], seq)
	}
	return n
}

func (s *Suite) RandomNonce() ([]byte, error) {
	n := make([]byte, s.NonceSize())
	if _, err := rand.Read(n); err != nil {
		return nil, err
	}
	return n, nil
}

// KeyBytes is a test helper.
func (s *Suite) KeyBytes() []byte { return s.key }
