// Package protocol defines BRkit's wire format: the message envelope, the
// typed payloads carried inside it, and the DNS framing used to move bytes
// across the wire.
//
// The package is deliberately free of I/O, timers and global state: every
// rule expressed here can be unit-tested with plain byte slices. That
// property is what makes the protocol auditable, and it is the boundary the
// rest of the tree is built around.
//
// Layering (each layer only knows the one below it):
//
//	L5 tasking    task states, leases, results
//	L4 session    handshake, keys, replay window, liveness
//	L3 envelope   header + AEAD payload  (this file)
//	L2 framing    chunk header + base32 labels (dnswire.go)
//	L1 transport  DNS/UDP (listener, agent/transport)
package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// Version is the envelope version. It is the first byte on the wire so a
	// future v2 can be rolled out side by side without ambiguity.
	Version = 1

	// HeaderLen is the fixed envelope header size in bytes.
	HeaderLen = 28

	// KexLen is the cleartext key-exchange block carried by REGISTER and
	// REGISTER_ACK: 32-byte X25519 public key, 16-byte nonce and a 24-byte
	// AEAD nonce. Keeping it outside the ciphertext is what lets the server
	// derive the handshake key before it can decrypt anything.
	KexLen = 32 + 16 + 24

	// MaxPayload bounds a single logical message. DNS responses are the
	// bottleneck (~1.2 KiB with EDNS0), so anything larger must be split by
	// the tasking layer rather than by the envelope.
	MaxPayload = 32 * 1024
)

// MsgType enumerates the message vocabulary. Values are stable on the wire.
type MsgType uint8

const (
	MsgRegister    MsgType = 0x01 // agent -> server: first contact + metadata + capabilities
	MsgRegisterAck MsgType = 0x02 // server -> agent: session id, server key share, initial policy
	MsgCheckin     MsgType = 0x03 // agent -> server: acks + results + "any tasks for me?"
	MsgTask        MsgType = 0x04 // server -> agent: one or more TaskSpec
	MsgResult      MsgType = 0x05 // agent -> server: standalone result batch (urgent path)
	MsgPing        MsgType = 0x06 // agent -> server: liveness only, no work
	MsgAck         MsgType = 0x07 // agent -> server: task accepted, execution started
	MsgControl     MsgType = 0x08 // server -> agent: policy change (sleep, jitter, hours, kill date)
)

func (m MsgType) String() string {
	switch m {
	case MsgRegister:
		return "REGISTER"
	case MsgRegisterAck:
		return "REGISTER_ACK"
	case MsgCheckin:
		return "CHECKIN"
	case MsgTask:
		return "TASK"
	case MsgResult:
		return "RESULT"
	case MsgPing:
		return "PING"
	case MsgAck:
		return "ACK"
	case MsgControl:
		return "CONTROL"
	default:
		return fmt.Sprintf("UNKNOWN(0x%02x)", uint8(m))
	}
}

func (m MsgType) Valid() bool { return m >= MsgRegister && m <= MsgControl }

// Header flags.
const (
	FlagResponse uint16 = 1 << 0 // set by the server on reply envelopes
	FlagUrgent   uint16 = 1 << 1 // hint: do not wait for the next scheduled tick
)

// Header is the cleartext, authenticated part of every envelope.
//
//	offset size field
//	0      1    version
//	1      1    msg_type
//	2      2    flags
//	4      2    key_id        (REGISTER only: which PSK the agent was built with)
//	6      4    session_tag   (routing hint, HMAC(PSK, agent_id)[:4])
//	10     8    seq           (per-direction monotonic counter, starts at 1)
//	18     8    ts_ms         (sender clock, unix milliseconds)
//	26     2    payload_len   (ciphertext length on the wire, tag included)
//
// The whole header is fed to the AEAD as associated data, so every field is
// integrity protected even though only the payload is encrypted. session_tag
// lets the server index a session in O(1) without putting the agent UUID on
// the wire - - an observer learns a rotating 4-byte handle, nothing else.
type Header struct {
	Version     uint8
	Type        MsgType
	Flags       uint16
	KeyID       uint16
	SessionTag  uint32
	Seq         uint64
	TimestampMS uint64
	PayloadLen  uint16
}

func (h Header) Marshal() []byte {
	b := make([]byte, HeaderLen)
	b[0] = h.Version
	b[1] = byte(h.Type)
	binary.BigEndian.PutUint16(b[2:], h.Flags)
	binary.BigEndian.PutUint16(b[4:], h.KeyID)
	binary.BigEndian.PutUint32(b[6:], h.SessionTag)
	binary.BigEndian.PutUint64(b[10:], h.Seq)
	binary.BigEndian.PutUint64(b[18:], h.TimestampMS)
	binary.BigEndian.PutUint16(b[26:], h.PayloadLen)
	return b
}

var (
	ErrShortEnvelope = errors.New("protocol: envelope too short")
	ErrBadVersion    = errors.New("protocol: unsupported envelope version")
	ErrBadType       = errors.New("protocol: unknown message type")
	ErrLength        = errors.New("protocol: payload length mismatch")
	ErrTooLarge      = errors.New("protocol: payload exceeds limit")
)

func ParseHeader(b []byte) (Header, error) {
	if len(b) < HeaderLen {
		return Header{}, ErrShortEnvelope
	}
	h := Header{
		Version:     b[0],
		Type:        MsgType(b[1]),
		Flags:       binary.BigEndian.Uint16(b[2:]),
		KeyID:       binary.BigEndian.Uint16(b[4:]),
		SessionTag:  binary.BigEndian.Uint32(b[6:]),
		Seq:         binary.BigEndian.Uint64(b[10:]),
		TimestampMS: binary.BigEndian.Uint64(b[18:]),
		PayloadLen:  binary.BigEndian.Uint16(b[26:]),
	}
	if h.Version != Version {
		return Header{}, ErrBadVersion
	}
	if !h.Type.Valid() {
		return Header{}, ErrBadType
	}
	return h, nil
}

// Envelope is a header plus an optional cleartext key-exchange block plus the
// ciphertext payload.
type Envelope struct {
	Header  Header
	Kex     []byte // only for REGISTER / REGISTER_ACK
	Payload []byte // ciphertext
}

func (e *Envelope) Marshal() ([]byte, error) {
	if len(e.Payload) > MaxPayload || len(e.Payload) > 0xFFFF {
		return nil, ErrTooLarge
	}
	e.Header.PayloadLen = uint16(len(e.Payload))
	out := make([]byte, 0, HeaderLen+len(e.Kex)+len(e.Payload))
	out = append(out, e.Header.Marshal()...)
	out = append(out, e.Kex...)
	out = append(out, e.Payload...)
	return out, nil
}

func Parse(b []byte) (*Envelope, error) {
	if len(b) < HeaderLen {
		return nil, ErrShortEnvelope
	}
	h, err := ParseHeader(b[:HeaderLen])
	if err != nil {
		return nil, err
	}
	rest := b[HeaderLen:]
	var kex []byte
	if h.Type == MsgRegister || h.Type == MsgRegisterAck {
		if len(rest) < KexLen {
			return nil, fmt.Errorf("%w: kex block missing", ErrShortEnvelope)
		}
		kex = rest[:KexLen]
		rest = rest[KexLen:]
	}
	if len(rest) != int(h.PayloadLen) {
		return nil, fmt.Errorf("%w: header says %d, got %d", ErrLength, h.PayloadLen, len(rest))
	}
	return &Envelope{Header: h, Kex: kex, Payload: rest}, nil
}

// AAD returns the associated data bound to the ciphertext. Both peers must
// derive it from the exact same header bytes before sealing/opening.
func (e *Envelope) AAD() []byte { return e.Header.Marshal() }
