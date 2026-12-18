// Package session owns everything the server knows about a live agent:
// the handshake, the derived keys, the replay window and liveness.
//
// It is deliberately a server-side package. An earlier draft of this project
// put "manager" on both sides; that conflates two different jobs. The agent
// has a *client* (a state machine that must survive reconnects), the server
// has a *registry* (many sessions, indexing, eviction). Splitting them is
// what keeps the code honest when the protocol grows a second transport.
package session

import (
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	brcrypto "brkit/internal/crypto"
	"brkit/internal/protocol"
)

type State int

const (
	StateEstablished State = iota + 1
	StateClosed
)

func (s State) String() string {
	switch s {
	case StateEstablished:
		return "established"
	case StateClosed:
		return "closed"
	default:
		return "unknown"
	}
}

// Session is one authenticated agent conversation.
type Session struct {
	mu sync.Mutex

	ID      string
	AgentID string
	Tag     uint32
	State   State

	Meta    protocol.Register
	PSKName string
	Peer    string

	SuiteC2S *brcrypto.Suite
	SuiteS2C *brcrypto.Suite
	In       protocol.Window

	seqOut uint64

	CreatedAt time.Time
	LastSeen  time.Time
	Pulses    int
	BytesIn   int64
	BytesOut  int64

	Policy protocol.AgentConfig
	Caps   map[string]bool
}

func (s *Session) nextSeq() uint64 {
	s.seqOut++
	return s.seqOut
}

// HasCap reports whether the agent advertised the capability and the PSK
// allow-list (if any) permits it.
func (s *Session) HasCap(cap string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Caps[cap]
}

func (s *Session) Touch(now time.Time) {
	s.mu.Lock()
	s.LastSeen = now
	s.Pulses++
	s.mu.Unlock()
}

func (s *Session) Idle(now time.Time) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return now.Sub(s.LastSeen)
}

type View struct {
	ID        string
	AgentID   string
	Tag       uint32
	State     State
	Peer      string
	Hostname  string
	Username  string
	OS        string
	Arch      string
	Caps      []string
	CreatedAt time.Time
	LastSeen  time.Time
	Pulses    int
	BytesIn   int64
	BytesOut  int64
	PSK       string
}

func (s *Session) View() View {
	s.mu.Lock()
	defer s.mu.Unlock()
	caps := make([]string, 0, len(s.Caps))
	for c := range s.Caps {
		caps = append(caps, c)
	}
	return View{
		ID: s.ID, AgentID: s.AgentID, Tag: s.Tag, State: s.State,
		Peer: s.Peer, Hostname: s.Meta.Hostname, Username: s.Meta.Username,
		OS: s.Meta.OS, Arch: s.Meta.Arch, Caps: caps,
		CreatedAt: s.CreatedAt, LastSeen: s.LastSeen, Pulses: s.Pulses,
		BytesIn: s.BytesIn, BytesOut: s.BytesOut, PSK: s.PSKName,
	}
}

// PSK is one engagement key. AllowCaps scopes what an agent built with this
// key may ever do - - the protocol-level equivalent of an engagement rule of
// engagement.
type PSK struct {
	ID          uint16
	Name        string
	Key         []byte
	Suite       string
	AllowCaps   []string
	Policy      *protocol.AgentConfig
	MaxSessions int
}

type Options struct {
	Skew         time.Duration // accepted clock drift for ts_ms
	SessionTTL   time.Duration // idle time before a session is closed
	RegisterTTL  time.Duration // how long a (agent, nonce) pair is remembered
	Padding      protocol.Padding
	DefaultPolicy protocol.AgentConfig
}

func DefaultOptions() Options {
	return Options{
		Skew:          5 * time.Minute,
		SessionTTL:    10 * time.Minute,
		RegisterTTL:   10 * time.Minute,
		Padding:       protocol.Padding{Bucket: 96, Min: 8, Max: 96},
		DefaultPolicy: protocol.DefaultConfig(),
	}
}

var (
	ErrUnknownKey    = errors.New("session: unknown key id")
	ErrWrongType     = errors.New("session: unexpected message type")
	ErrMalformed     = errors.New("session: malformed handshake")
	ErrAuth          = errors.New("session: authentication failed")
	ErrRegisterReplay = errors.New("session: replayed registration")
	ErrTagCollision  = errors.New("session: session tag collision")
	ErrUnknownSession = errors.New("session: unknown session")
	ErrClosed        = errors.New("session: session closed")
	ErrStale          = errors.New("session: stale timestamp")
	ErrReplay        = errors.New("session: replay detected")
	ErrTooMany       = errors.New("session: too many sessions for this key")
)

type Manager struct {
	opts Options
	now  func() time.Time

	mu      sync.RWMutex
	psks    map[uint16]*PSK
	byTag   map[uint32]*Session
	byAgent map[string]*Session
	seen    map[string]time.Time
	padding protocol.Padding
}

func NewManager(psks []*PSK, opts Options) (*Manager, error) {
	m := &Manager{
		opts:    opts,
		now:     time.Now,
		psks:    map[uint16]*PSK{},
		byTag:   map[uint32]*Session{},
		byAgent: map[string]*Session{},
		seen:    map[string]time.Time{},
		padding: opts.Padding,
	}
	for _, p := range psks {
		if len(p.Key) != 32 {
			return nil, fmt.Errorf("session: psk %q must be 32 bytes", p.Name)
		}
		if p.ID == 0 {
			p.ID = brcrypto.KeyID(p.Key)
		}
		if p.Suite == "" {
			p.Suite = "xchacha20poly1305"
		}
		if _, dup := m.psks[p.ID]; dup {
			return nil, fmt.Errorf("session: duplicate key id %04x", p.ID)
		}
		m.psks[p.ID] = p
	}
	return m, nil
}

func (m *Manager) psk(id uint16) *PSK { return m.psks[id] }

// HandleRegister authenticates a REGISTER, creates the session and returns
// the sealed REGISTER_ACK.
func (m *Manager) HandleRegister(env *protocol.Envelope, peer string, now time.Time) (*protocol.Envelope, *Session, error) {
	if env.Header.Type != protocol.MsgRegister {
		return nil, nil, ErrWrongType
	}
	psk := m.psk(env.Header.KeyID)
	if psk == nil {
		return nil, nil, ErrUnknownKey
	}
	if len(env.Kex) != protocol.KexLen {
		return nil, nil, ErrMalformed
	}
	clientPub := env.Kex[0:32]
	clientNonce := env.Kex[32:48]
	nonce := env.Kex[48:72]

	hsKey := brcrypto.HandshakeKey(psk.Key, clientPub, clientNonce)
	hs, err := brcrypto.NewSuite(psk.Suite, hsKey)
	if err != nil {
		return nil, nil, err
	}
	pt, err := hs.Open(takeNonce(nonce, hs), env.Payload, env.AAD())
	if err != nil {
		return nil, nil, ErrAuth
	}
	var reg protocol.Register
	if err := protocol.Decode(pt, &reg); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if err := reg.Validate(); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}

	// A REGISTER is replayable byte-for-byte by anyone who saw it. The
	// (agent, nonce) cache makes a second copy a no-op instead of a second
	// session; the attacker still cannot derive the keys.
	replayKey := reg.AgentID + "|" + hex.EncodeToString(clientNonce)
	m.mu.Lock()
	if t, ok := m.seen[replayKey]; ok && now.Sub(t) < m.opts.RegisterTTL {
		m.mu.Unlock()
		return nil, nil, ErrRegisterReplay
	}
	m.seen[replayKey] = now
	active := 0
	for _, s := range m.byAgent {
		if s.PSKName == psk.Name && s.State == StateEstablished {
			active++
		}
	}
	if psk.MaxSessions > 0 && active >= psk.MaxSessions {
		m.mu.Unlock()
		return nil, nil, ErrTooMany
	}
	m.mu.Unlock()

	serverPriv, err := brcrypto.GenerateEphemeral()
	if err != nil {
		return nil, nil, err
	}
	dh, err := brcrypto.Shared(serverPriv, clientPub)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	serverPub := brcrypto.PublicKeyBytes(serverPriv)
	serverNonce, err := brcrypto.RandomBytes(16)
	if err != nil {
		return nil, nil, err
	}
	c2s, s2c, err := brcrypto.SessionKeys(psk.Key, brcrypto.Transcript(clientPub, serverPub, clientNonce, serverNonce), dh)
	if err != nil {
		return nil, nil, err
	}
	suiteC2S, err := brcrypto.NewSuite(psk.Suite, c2s)
	if err != nil {
		return nil, nil, err
	}
	suiteS2C, err := brcrypto.NewSuite(psk.Suite, s2c)
	if err != nil {
		return nil, nil, err
	}

	caps := map[string]bool{}
	for _, c := range reg.Capabilities {
		if len(psk.AllowCaps) > 0 && !contains(psk.AllowCaps, c) {
			continue
		}
		caps[c] = true
	}
	if len(caps) == 0 {
		return nil, nil, fmt.Errorf("%w: no permitted capabilities", ErrMalformed)
	}

	tag := brcrypto.SessionTag(psk.Key, []byte(reg.AgentID))
	policy := m.opts.DefaultPolicy
	if psk.Policy != nil {
		policy.Merge(*psk.Policy)
	}

	sess := &Session{
		ID:        newID(),
		AgentID:   reg.AgentID,
		Tag:       tag,
		State:     StateEstablished,
		Meta:      reg,
		PSKName:   psk.Name,
		Peer:      peer,
		SuiteC2S:  suiteC2S,
		SuiteS2C:  suiteS2C,
		CreatedAt: now,
		LastSeen:  now,
		Policy:    policy,
		Caps:      caps,
	}

	m.mu.Lock()
	if old := m.byTag[tag]; old != nil && old.AgentID != reg.AgentID {
		m.mu.Unlock()
		return nil, nil, ErrTagCollision
	}
	if old := m.byAgent[reg.AgentID]; old != nil {
		// Re-registration (agent restart, network change) replaces the
		// session. Task state is keyed by agent id and therefore survives.
		old.mu.Lock()
		old.State = StateClosed
		old.mu.Unlock()
		delete(m.byTag, old.Tag)
	}
	m.byTag[tag] = sess
	m.byAgent[reg.AgentID] = sess
	m.mu.Unlock()

	ack := protocol.RegisterAck{
		SessionID:    sess.ID,
		ServerTimeMS: now.UnixMilli(),
		Config:       policy,
	}
	env2, err := m.sealWithKex(sess, protocol.MsgRegisterAck, ack, serverPub, serverNonce, now)
	if err != nil {
		return nil, nil, err
	}
	return env2, sess, nil
}

func (m *Manager) sealWithKex(s *Session, mt protocol.MsgType, payload any, pub, n []byte, now time.Time) (*protocol.Envelope, error) {
	pt, err := protocol.Encode(payload, m.padding)
	if err != nil {
		return nil, err
	}
	nonce, err := s.SuiteS2C.RandomNonce()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	seq := s.nextSeq()
	s.mu.Unlock()
	h := protocol.Header{
		Version:     protocol.Version,
		Type:        mt,
		Flags:       protocol.FlagResponse,
		SessionTag:  s.Tag,
		Seq:         seq,
		TimestampMS: uint64(now.UnixMilli()),
		PayloadLen:  uint16(s.SuiteS2C.SealedLen(len(pt))),
	}
	ct, err := s.SuiteS2C.Seal(takeNonce(nonce, s.SuiteS2C), pt, h.Marshal())
	if err != nil {
		return nil, err
	}
	kex := make([]byte, 0, protocol.KexLen)
	kex = append(kex, pub...)
	kex = append(kex, n...)
	kex = append(kex, padNonce(nonce, 24)...)
	return &protocol.Envelope{Header: h, Kex: kex, Payload: ct}, nil
}

// Open authenticates and decrypts one inbound message.
func (m *Manager) Open(env *protocol.Envelope, now time.Time) (*Session, []byte, error) {
	if env.Header.Type == protocol.MsgRegister || env.Header.Type == protocol.MsgRegisterAck {
		return nil, nil, ErrWrongType
	}
	m.mu.RLock()
	s := m.byTag[env.Header.SessionTag]
	m.mu.RUnlock()
	if s == nil {
		return nil, nil, ErrUnknownSession
	}
	s.mu.Lock()
	state := s.State
	s.mu.Unlock()
	if state != StateEstablished {
		return nil, nil, ErrClosed
	}

	ts := time.UnixMilli(int64(env.Header.TimestampMS))
	if d := now.Sub(ts); d > m.opts.Skew || d < -m.opts.Skew {
		return nil, nil, ErrStale
	}

	pt, err := s.SuiteC2S.Open(s.SuiteC2S.SeqNonce(env.Header.Seq), env.Payload, env.AAD())
	if err != nil {
		return nil, nil, ErrAuth
	}
	// Authenticate first, then advance the replay window: an unauthenticated
	// frame must never be able to poison the window.
	s.mu.Lock()
	ok := s.In.Accept(env.Header.Seq)
	if ok {
		s.LastSeen = now
		s.Pulses++
		s.BytesIn += int64(len(env.Payload) + protocol.HeaderLen)
	}
	s.mu.Unlock()
	if !ok {
		return nil, nil, ErrReplay
	}
	return s, pt, nil
}

// Seal builds an outbound envelope for an established session.
func (m *Manager) Seal(s *Session, mt protocol.MsgType, payload any, now time.Time) (*protocol.Envelope, error) {
	pt, err := protocol.Encode(payload, m.padding)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	seq := s.nextSeq()
	s.mu.Unlock()
	h := protocol.Header{
		Version:     protocol.Version,
		Type:        mt,
		Flags:       protocol.FlagResponse,
		SessionTag:  s.Tag,
		Seq:         seq,
		TimestampMS: uint64(now.UnixMilli()),
		PayloadLen:  uint16(s.SuiteS2C.SealedLen(len(pt))),
	}
	ct, err := s.SuiteS2C.Seal(s.SuiteS2C.SeqNonce(seq), pt, h.Marshal())
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.BytesOut += int64(len(ct) + protocol.HeaderLen)
	s.mu.Unlock()
	return &protocol.Envelope{Header: h, Payload: ct}, nil
}

// RegisterAckPlain is exposed for tests that want to inspect the handshake
// without a full server.
func (m *Manager) RegisterAckPlain(env *protocol.Envelope, psk *PSK) (*protocol.RegisterAck, error) {
	if len(env.Kex) != protocol.KexLen {
		return nil, ErrMalformed
	}
	hsKey := brcrypto.HandshakeKey(psk.Key, env.Kex[0:32], env.Kex[32:48])
	hs, err := brcrypto.NewSuite(psk.Suite, hsKey)
	if err != nil {
		return nil, err
	}
	pt, err := hs.Open(takeNonce(env.Kex[48:72], hs), env.Payload, env.AAD())
	if err != nil {
		return nil, err
	}
	var a protocol.RegisterAck
	if err := protocol.Decode(pt, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

// Sweep closes idle sessions and expires the registration replay cache.
func (m *Manager) Sweep(now time.Time) []View {
	m.mu.Lock()
	var closed []View
	for tag, s := range m.byTag {
		if s.Idle(now) > m.opts.SessionTTL {
			s.mu.Lock()
			s.State = StateClosed
			v := s.ViewLocked()
			s.mu.Unlock()
			closed = append(closed, v)
			delete(m.byTag, tag)
			if cur := m.byAgent[s.AgentID]; cur == s {
				delete(m.byAgent, s.AgentID)
			}
		}
	}
	for k, t := range m.seen {
		if now.Sub(t) > m.opts.RegisterTTL {
			delete(m.seen, k)
		}
	}
	m.mu.Unlock()
	return closed
}

func (s *Session) ViewLocked() View {
	caps := make([]string, 0, len(s.Caps))
	for c := range s.Caps {
		caps = append(caps, c)
	}
	return View{
		ID: s.ID, AgentID: s.AgentID, Tag: s.Tag, State: s.State,
		Peer: s.Peer, Hostname: s.Meta.Hostname, Username: s.Meta.Username,
		OS: s.Meta.OS, Arch: s.Meta.Arch, Caps: caps,
		CreatedAt: s.CreatedAt, LastSeen: s.LastSeen, Pulses: s.Pulses,
		BytesIn: s.BytesIn, BytesOut: s.BytesOut, PSK: s.PSKName,
	}
}

func (m *Manager) Get(agentID string) *Session {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.byAgent[agentID]
}

func (m *Manager) List() []View {
	m.mu.RLock()
	sessions := make([]*Session, 0, len(m.byAgent))
	for _, s := range m.byAgent {
		sessions = append(sessions, s)
	}
	m.mu.RUnlock()
	out := make([]View, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, s.View())
	}
	return out
}

func (m *Manager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.byAgent)
}

func takeNonce(n []byte, s *brcrypto.Suite) []byte {
	if len(n) < s.NonceSize() {
		return n
	}
	return n[:s.NonceSize()]
}

func padNonce(n []byte, size int) []byte {
	if len(n) >= size {
		return n[:size]
	}
	out := make([]byte, size)
	copy(out, n)
	return out
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func newID() string {
	b, err := brcrypto.RandomBytes(8)
	if err != nil {
		return "0000000000000000"
	}
	return hex.EncodeToString(b)
}
