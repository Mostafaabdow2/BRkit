package session_test

import (
	"crypto/sha256"
	"testing"
	"time"

	brcrypto "brkit/internal/crypto"
	"brkit/internal/protocol"
	"brkit/internal/session"
)

// clientRegister mirrors what agent.Client does, so a failure here points at
// the server side and vice versa.
func clientRegister(t *testing.T, psk []byte, reg protocol.Register) (*protocol.Envelope, *brcrypto.Suite, *protocol.Header) {
	t.Helper()
	priv, err := brcrypto.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	pub := brcrypto.PublicKeyBytes(priv)
	cnonce, err := brcrypto.RandomBytes(16)
	if err != nil {
		t.Fatal(err)
	}
	hs, err := brcrypto.NewSuite("xchacha20poly1305", brcrypto.HandshakeKey(psk, pub, cnonce))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := protocol.Encode(reg, protocol.Padding{Bucket: 96, Min: 8, Max: 64})
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := hs.RandomNonce()
	if err != nil {
		t.Fatal(err)
	}
	h := protocol.Header{
		Version:     protocol.Version,
		Type:        protocol.MsgRegister,
		KeyID:       brcrypto.KeyID(psk),
		TimestampMS: uint64(time.Now().UnixMilli()),
		PayloadLen:  uint16(hs.SealedLen(len(pt))),
	}
	ct, err := hs.Seal(nonce, pt, h.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	kex := append(append(append([]byte{}, pub...), cnonce...), nonce...)
	env := &protocol.Envelope{Header: h, Kex: kex, Payload: ct}
	raw, err := env.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := protocol.Parse(raw)
	if err != nil {
		t.Fatalf("parse own envelope: %v", err)
	}
	return parsed, hs, &h
}

func TestHandshakeInProcess(t *testing.T) {
	psk := sha256.Sum256([]byte("test-psk"))
	mgr, err := session.NewManager([]*session.PSK{{Name: "t", Key: psk[:]}}, session.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	env, _, _ := clientRegister(t, psk[:], protocol.Register{
		AgentID: "agent-1", Hostname: "h", Username: "u", Arch: "amd64", OS: "linux",
		ProtocolVersion: protocol.Version,
		Capabilities:    []string{protocol.CapNoop, protocol.CapSysinfo},
	})
	ackEnv, sess, err := mgr.HandleRegister(env, "peer", time.Now())
	if err != nil {
		t.Fatalf("handle register: %v", err)
	}
	if ackEnv == nil || sess == nil {
		t.Fatal("nil ack")
	}
	if len(ackEnv.Kex) != protocol.KexLen {
		t.Fatalf("kex length %d", len(ackEnv.Kex))
	}
	t.Logf("agent=%s session=%s tag=%08x", sess.AgentID, sess.ID, sess.Tag)

	// The ack must open under the derived server->client key.
	rx := sess.SuiteS2C
	pt, err := rx.Open(ackEnv.Kex[48:72][:rx.NonceSize()], ackEnv.Payload, ackEnv.AAD())
	if err != nil {
		t.Fatalf("open ack: %v", err)
	}
	var a protocol.RegisterAck
	if err := protocol.Decode(pt, &a); err != nil {
		t.Fatal(err)
	}
	if a.SessionID == "" {
		t.Fatal("empty session id")
	}
}
