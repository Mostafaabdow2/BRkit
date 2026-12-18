// Package crypto holds the key schedule and AEAD suites used by BRkit.
//
// Design notes:
//
//   - The long-term secret is a 32-byte pre-shared key provisioned at build
//     time (or, better, injected by the implant loader). It never travels.
//   - The handshake is an ephemeral X25519 exchange *mixed* with the PSK, in
//     the spirit of Noise's "psk" modifier: an active attacker learns nothing
//     and a passive one cannot decrypt even if a future PSK leaks, because
//     the session key also depends on two ephemeral private keys.
//   - Every key has one job. HKDF-SHA256 with explicit labels derives the
//     handshake key, the master secret, and two directional traffic keys.
//     Directional keys mean the same sequence number can be used in both
//     directions without a nonce collision.
package crypto

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	labelKeyID   = "brkit/v1/key-id"
	labelTag     = "brkit/v1/session-tag"
	labelHS      = "brkit/v1/handshake"
	labelMaster  = "brkit/v1/master"
	labelC2S     = "brkit/v1/traffic/c2s"
	labelS2C     = "brkit/v1/traffic/s2c"
	labelReserve = "brkit/v1/reserved"
)

var ErrKeySize = errors.New("crypto: key must be 32 bytes")

// KeyID is a 16-bit hint that tells the server which PSK an agent was built
// with. It is a hash, not the key: leaking it reveals nothing.
func KeyID(psk []byte) uint16 {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(labelKeyID))
	sum := mac.Sum(nil)
	return binary.BigEndian.Uint16(sum[:2])
}

// SessionTag derives the 4-byte routing handle for a session. Because it is
// an HMAC under the PSK, an observer cannot link tags to agent identifiers,
// and a server that does not hold the PSK cannot compute them either.
func SessionTag(psk, agentID []byte) uint32 {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(labelTag))
	mac.Write(agentID)
	sum := mac.Sum(nil)
	return binary.BigEndian.Uint32(sum[:4])
}

func derive(secret, salt []byte, info string, n int) []byte {
	out, err := hkdf.Key(sha256.New, secret, salt, info, n)
	if err != nil {
		panic("crypto: hkdf: " + err.Error()) // only fails on invalid length
	}
	return out
}

// HandshakeKey is unique to one registration attempt: it is salted with the
// client's ephemeral public key and nonce, so even a replayed REGISTER does
// not reuse an AEAD key.
func HandshakeKey(psk, clientPub, clientNonce []byte) []byte {
	salt := make([]byte, 0, len(clientPub)+len(clientNonce))
	salt = append(salt, clientPub...)
	salt = append(salt, clientNonce...)
	return derive(psk, salt, labelHS, 32)
}

// SessionKeys mixes the PSK, the transcript and the X25519 shared secret.
// transcript = clientPub || serverPub || clientNonce || serverNonce.
func SessionKeys(psk, transcript, dh []byte) (c2s, s2c []byte, err error) {
	if len(psk) != 32 {
		return nil, nil, ErrKeySize
	}
	salt := make([]byte, 0, len(transcript)+len(dh))
	salt = append(salt, transcript...)
	salt = append(salt, dh...)
	master := derive(psk, salt, labelMaster, 32)
	c2s = derive(master, nil, labelC2S, 32)
	s2c = derive(master, nil, labelS2C, 32)
	// Wipe the intermediate value; only the two directional keys survive.
	for i := range master {
		master[i] = 0
	}
	return c2s, s2c, nil
}

func GenerateEphemeral() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

func PublicKeyBytes(priv *ecdh.PrivateKey) []byte { return priv.PublicKey().Bytes() }

func Shared(priv *ecdh.PrivateKey, peerPub []byte) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(peerPub)
	if err != nil {
		return nil, fmt.Errorf("crypto: peer public key: %w", err)
	}
	return priv.ECDH(pub)
}

func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// Transcript builds the canonical byte string both sides hash into the KDF.
// Order matters and must never change between versions.
func Transcript(clientPub, serverPub, clientNonce, serverNonce []byte) []byte {
	out := make([]byte, 0, len(clientPub)+len(serverPub)+len(clientNonce)+len(serverNonce))
	out = append(out, clientPub...)
	out = append(out, serverPub...)
	out = append(out, clientNonce...)
	out = append(out, serverNonce...)
	return out
}

// Fingerprint is a human-facing identifier for a PSK (shown in server logs
// so an operator can tell two engagement keys apart without printing them).
func Fingerprint(psk []byte) string {
	sum := sha256.Sum256(append([]byte(labelReserve), psk...))
	return fmt.Sprintf("%02x%02x%02x%02x", sum[0], sum[1], sum[2], sum[3])
}
