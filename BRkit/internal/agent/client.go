package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	brcrypto "brkit/internal/crypto"
	"brkit/internal/protocol"
)

var (
	ErrHandshake   = errors.New("agent: handshake failed")
	ErrTagMismatch = errors.New("agent: session tag mismatch")
	ErrUnexpected  = errors.New("agent: unexpected response")
)

// Client is the agent-side session state machine: it performs the handshake,
// keeps the outbound counter and the inbound replay window, and seals every
// message the same way the server expects.
type Client struct {
	tr      *Transport
	psk     []byte
	suite   string
	keyID   uint16
	agentID string
	meta    protocol.Register
	log     *slog.Logger

	mu      sync.Mutex
	tag     uint32
	suiteTx *brcrypto.Suite
	suiteRx *brcrypto.Suite
	seqOut  uint64
	winRx   protocol.Window
	session string
	config  protocol.AgentConfig
}

func NewClient(tr *Transport, psk []byte, meta protocol.Register, log *slog.Logger) (*Client, error) {
	if len(psk) != 32 {
		return nil, errors.New("agent: psk must be 32 bytes")
	}
	if log == nil {
		log = slog.Default()
	}
	meta.ProtocolVersion = protocol.Version
	if meta.AgentID == "" {
		return nil, errors.New("agent: agent id required")
	}
	return &Client{
		tr:      tr,
		psk:     psk,
		suite:   "xchacha20poly1305",
		keyID:   brcrypto.KeyID(psk),
		agentID: meta.AgentID,
		meta:    meta,
		log:     log,
	}, nil
}

func (c *Client) SessionID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.session
}

func (c *Client) Tag() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tag
}

func (c *Client) Config() protocol.AgentConfig {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.config
}

// Material exposes the negotiated session material. It exists for the
// conformance probe (cmd/probe), which has to forge replayed, stale and
// tampered frames to prove the server rejects them. Production code paths
// never call it.
func (c *Client) Material() (tag uint32, tx, rx *brcrypto.Suite, seq uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tag, c.suiteTx, c.suiteRx, c.seqOut
}

// Register performs the REGISTER / REGISTER_ACK handshake and installs the
// resulting session keys.
func (c *Client) Register(ctx context.Context) (*protocol.RegisterAck, error) {
	priv, err := brcrypto.GenerateEphemeral()
	if err != nil {
		return nil, err
	}
	clientPub := brcrypto.PublicKeyBytes(priv)
	clientNonce, err := brcrypto.RandomBytes(16)
	if err != nil {
		return nil, err
	}
	hsKey := brcrypto.HandshakeKey(c.psk, clientPub, clientNonce)
	hs, err := brcrypto.NewSuite(c.suite, hsKey)
	if err != nil {
		return nil, err
	}
	pt, err := protocol.Encode(c.meta, protocol.Padding{Bucket: 96, Min: 8, Max: 64})
	if err != nil {
		return nil, err
	}
	nonce, err := hs.RandomNonce()
	if err != nil {
		return nil, err
	}
	h := protocol.Header{
		Version:     protocol.Version,
		Type:        protocol.MsgRegister,
		KeyID:       c.keyID,
		Seq:         0, // handshakes carry no session counter
		TimestampMS: uint64(time.Now().UnixMilli()),
		PayloadLen:  uint16(hs.SealedLen(len(pt))),
	}
	ct, err := hs.Seal(takeNonce(nonce, hs), pt, h.Marshal())
	if err != nil {
		return nil, err
	}
	kex := make([]byte, 0, protocol.KexLen)
	kex = append(kex, clientPub...)
	kex = append(kex, clientNonce...)
	kex = append(kex, padTo(nonce, 24)...)

	raw, err := (&protocol.Envelope{Header: h, Kex: kex, Payload: ct}).Marshal()
	if err != nil {
		return nil, err
	}
	resp, err := c.tr.Exchange(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHandshake, err)
	}
	ackEnv, err := protocol.Parse(resp)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHandshake, err)
	}
	if ackEnv.Header.Type != protocol.MsgRegisterAck || len(ackEnv.Kex) != protocol.KexLen {
		return nil, fmt.Errorf("%w: unexpected reply", ErrHandshake)
	}
	serverPub := ackEnv.Kex[0:32]
	serverNonce := ackEnv.Kex[32:48]
	ackNonce := ackEnv.Kex[48:72]

	dh, err := brcrypto.Shared(priv, serverPub)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHandshake, err)
	}
	c2s, s2c, err := brcrypto.SessionKeys(c.psk, brcrypto.Transcript(clientPub, serverPub, clientNonce, serverNonce), dh)
	if err != nil {
		return nil, err
	}
	suiteTx, err := brcrypto.NewSuite(c.suite, c2s)
	if err != nil {
		return nil, err
	}
	suiteRx, err := brcrypto.NewSuite(c.suite, s2c)
	if err != nil {
		return nil, err
	}
	// The ack is sealed under the *derived* server->client key: being able
	// to open it is the key confirmation that proves the server holds the
	// PSK and computed the same transcript.
	pt2, err := suiteRx.Open(takeNonce(ackNonce, suiteRx), ackEnv.Payload, ackEnv.AAD())
	if err != nil {
		return nil, fmt.Errorf("%w: ack did not authenticate", ErrHandshake)
	}
	var ack protocol.RegisterAck
	if err := protocol.Decode(pt2, &ack); err != nil {
		return nil, err
	}
	tag := brcrypto.SessionTag(c.psk, []byte(c.agentID))
	if ackEnv.Header.SessionTag != tag {
		return nil, ErrTagMismatch
	}

	c.mu.Lock()
	c.tag = tag
	c.suiteTx = suiteTx
	c.suiteRx = suiteRx
	c.seqOut = 0
	c.winRx = protocol.Window{}
	c.winRx.Accept(ackEnv.Header.Seq) // first server->client sequence
	c.session = ack.SessionID
	c.config = ack.Config
	c.mu.Unlock()
	return &ack, nil
}

// exchange seals one request, sends it and authenticates the reply.
func (c *Client) exchange(ctx context.Context, mt protocol.MsgType, req any, padding protocol.Padding) ([]byte, error) {
	c.mu.Lock()
	if c.suiteTx == nil {
		c.mu.Unlock()
		return nil, errors.New("agent: not registered")
	}
	c.seqOut++
	seq := c.seqOut
	tag := c.tag
	tx, rx := c.suiteTx, c.suiteRx
	cfg := c.config
	c.mu.Unlock()

	if padding.Max == 0 {
		padding = protocol.Padding{Bucket: 96, Min: cfg.PaddingMin, Max: cfg.PaddingMax}
	}
	pt, err := protocol.Encode(req, padding)
	if err != nil {
		return nil, err
	}
	h := protocol.Header{
		Version:     protocol.Version,
		Type:        mt,
		SessionTag:  tag,
		Seq:         seq,
		TimestampMS: uint64(time.Now().UnixMilli()),
		PayloadLen:  uint16(tx.SealedLen(len(pt))),
	}
	ct, err := tx.Seal(tx.SeqNonce(seq), pt, h.Marshal())
	if err != nil {
		return nil, err
	}
	raw, err := (&protocol.Envelope{Header: h, Payload: ct}).Marshal()
	if err != nil {
		return nil, err
	}
	respRaw, err := c.tr.Exchange(ctx, raw)
	if err != nil {
		return nil, err
	}
	resp, err := protocol.Parse(respRaw)
	if err != nil {
		return nil, err
	}
	if resp.Header.SessionTag != tag {
		return nil, ErrTagMismatch
	}
	if resp.Header.Type != mt || resp.Header.Flags&protocol.FlagResponse == 0 {
		return nil, fmt.Errorf("%w: type %s", ErrUnexpected, resp.Header.Type)
	}
	pt2, err := rx.Open(rx.SeqNonce(resp.Header.Seq), resp.Payload, resp.AAD())
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	ok := c.winRx.Accept(resp.Header.Seq)
	c.mu.Unlock()
	if !ok {
		return nil, protocol.ErrReplay
	}
	return pt2, nil
}

func (c *Client) Checkin(ctx context.Context, chk protocol.Checkin) (*protocol.CheckinAck, error) {
	pt, err := c.exchange(ctx, protocol.MsgCheckin, chk, protocol.Padding{})
	if err != nil {
		return nil, err
	}
	var ack protocol.CheckinAck
	if err := protocol.Decode(pt, &ack); err != nil {
		return nil, err
	}
	return &ack, nil
}

func (c *Client) Ping(ctx context.Context, p protocol.Ping) (*protocol.PingAck, error) {
	pt, err := c.exchange(ctx, protocol.MsgPing, p, protocol.Padding{})
	if err != nil {
		return nil, err
	}
	var ack protocol.PingAck
	if err := protocol.Decode(pt, &ack); err != nil {
		return nil, err
	}
	return &ack, nil
}

func (c *Client) SendResults(ctx context.Context, results []protocol.Result) (*protocol.ResultAck, error) {
	pt, err := c.exchange(ctx, protocol.MsgResult, protocol.ResultBatch{Results: results}, protocol.Padding{})
	if err != nil {
		return nil, err
	}
	var ack protocol.ResultAck
	if err := protocol.Decode(pt, &ack); err != nil {
		return nil, err
	}
	return &ack, nil
}

func (c *Client) SendAck(ctx context.Context, ids []string) error {
	_, err := c.exchange(ctx, protocol.MsgAck, protocol.AckMsg{TaskIDs: ids}, protocol.Padding{})
	return err
}

func takeNonce(n []byte, s *brcrypto.Suite) []byte {
	if len(n) < s.NonceSize() {
		return n
	}
	return n[:s.NonceSize()]
}

func padTo(n []byte, size int) []byte {
	out := make([]byte, size)
	copy(out, n)
	return out
}
