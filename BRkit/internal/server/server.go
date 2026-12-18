// Package server is the composition root for the server side. It is the
// only place that knows about every layer at once:
//
//	DNS socket -> chunk assembly -> envelope -> session auth -> tasking
//
// Everything below is injected as an interface or a concrete collaborator,
// so this file reads as the protocol's table of contents and nothing else
// has to know the whole picture. That is the property that makes the
// architecture maintainable: the wiring is explicit, the policy is not
// scattered.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"brkit/internal/listener"
	"brkit/internal/protocol"
	"brkit/internal/session"
	"brkit/internal/task"
)

type Config struct {
	ListenAddr string
	Domain     string
	PSKs       []*session.PSK
	Session    session.Options
	Task       task.Options
	UDPSize    uint16
	// OnSession runs once per successful registration, on a goroutine.
	// It is where an operator policy (seed tasks, initial control frame)
	// is applied; the protocol layer stays policy-free.
	OnSession func(*session.Session)
}

type Server struct {
	cfg      Config
	log      *slog.Logger
	Sessions *session.Manager
	Tasks    *task.Dispatcher
	Bus      *listener.Bus

	asm  *protocol.Assembler
	ctrl struct {
		sync.Mutex
		q map[string][]protocol.Control
	}

	dns     *listener.Server
	started time.Time
}

var errDrop = errors.New("server: drop frame")

func New(cfg Config, log *slog.Logger) (*Server, error) {
	if cfg.Domain == "" {
		return nil, errors.New("server: domain required")
	}
	if log == nil {
		log = slog.Default()
	}
	s := &Server{
		cfg:     cfg,
		log:     log,
		Bus:     listener.NewBus(),
		asm:     protocol.NewAssembler(45*time.Second, 32*1024),
		started: time.Now(),
	}
	if s.cfg.UDPSize == 0 {
		s.cfg.UDPSize = 1232
	}
	s.ctrl.q = map[string][]protocol.Control{}

	mgr, err := session.NewManager(cfg.PSKs, cfg.Session)
	if err != nil {
		return nil, err
	}
	s.Sessions = mgr
	s.Tasks = task.NewDispatcher(cfg.Task, s.capAllowed, log)
	return s, nil
}

// capAllowed enforces the capability contract at queue time: a task whose
// capability the agent never advertised is rejected before it can burn a
// lease, and the PSK allow-list narrows it further.
func (s *Server) capAllowed(agentID, capability string) bool {
	sess := s.Sessions.Get(agentID)
	if sess == nil {
		return false
	}
	return sess.HasCap(capability)
}

func (s *Server) Run(ctx context.Context) error {
	s.dns = listener.NewServer(s.cfg.ListenAddr, s, s.log)
	if err := s.dns.Listen(); err != nil {
		return fmt.Errorf("server: listen: %w", err)
	}
	s.log.Info("dns listener up",
		"addr", s.dns.LocalAddr().String(),
		"domain", s.cfg.Domain,
		"udp_size", s.cfg.UDPSize,
	)
	go s.maintenance(ctx)
	go func() {
		<-ctx.Done()
		_ = s.dns.Close()
	}()
	err := s.dns.Serve(ctx)
	if errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (s *Server) maintenance(ctx context.Context) {
	reap := time.NewTicker(time.Second)
	sweep := time.NewTicker(10 * time.Second)
	defer reap.Stop()
	defer sweep.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-reap.C:
			s.Tasks.Reap(now)
		case now := <-sweep.C:
			for _, v := range s.Sessions.Sweep(now) {
				s.log.Info("session closed", "agent", v.AgentID, "sid", v.ID, "reason", "idle")
				s.Bus.Publish(listener.Event{Kind: listener.EvSessionClose, AgentID: v.AgentID, SessionID: v.ID})
			}
			if n := s.asm.Sweep(now); n > 0 {
				s.log.Debug("expired partial assemblies", "count", n)
			}
		}
	}
}

// HandleFrame is the single entry point from the transport.
func (s *Server) HandleFrame(ctx context.Context, f listener.Frame) ([]byte, error) {
	labels, ok := protocol.SplitQName(f.QName, s.cfg.Domain)
	if !ok || len(labels) < 2 {
		return nil, errDrop
	}
	ch, err := protocol.ParseChunkHeader(labels[0])
	if err != nil {
		s.Bus.Publish(listener.Event{Kind: listener.EvMalformed, Detail: "chunk header"})
		return nil, errDrop
	}
	data, err := protocol.DataFromLabels(labels[1:])
	if err != nil {
		s.Bus.Publish(listener.Event{Kind: listener.EvMalformed, Detail: "data label"})
		return nil, errDrop
	}
	key := f.Peer + "|" + strconv.Itoa(int(ch.MsgID))
	full, done, err := s.asm.Add(key, ch, data, time.Now())
	if err != nil {
		s.Bus.Publish(listener.Event{Kind: listener.EvMalformed, Detail: err.Error()})
		return nil, errDrop
	}
	if !done {
		return nil, nil // partial: answer empty, expect more chunks
	}
	env, err := protocol.Parse(full)
	if err != nil {
		s.Bus.Publish(listener.Event{Kind: listener.EvMalformed, Detail: err.Error()})
		return nil, errDrop
	}
	return s.handleEnvelope(ctx, env, f.Peer)
}

func (s *Server) handleEnvelope(ctx context.Context, env *protocol.Envelope, peer string) ([]byte, error) {
	now := time.Now()

	if env.Header.Type == protocol.MsgRegister {
		ack, sess, err := s.Sessions.HandleRegister(env, peer, now)
		if err != nil {
			s.log.Warn("registration rejected", "peer", peer, "key_id", env.Header.KeyID, "err", err)
			s.Bus.Publish(listener.Event{Kind: listener.EvAuthFail, Detail: err.Error()})
			return nil, errDrop
		}
		s.log.Info("session established",
			"agent", sess.AgentID, "sid", sess.ID, "peer", peer,
			"host", sess.Meta.Hostname, "user", sess.Meta.Username,
			"os", sess.Meta.OS, "arch", sess.Meta.Arch,
			"caps", sess.Meta.Capabilities, "psk", sess.PSKName,
		)
		s.Bus.Publish(listener.Event{
			Kind: listener.EvSessionOpen, AgentID: sess.AgentID, SessionID: sess.ID,
			Detail: sess.Meta.Hostname,
		})
		if s.cfg.OnSession != nil {
			go s.cfg.OnSession(sess)
		}
		return marshal(ack)
	}
	if env.Header.Type == protocol.MsgRegisterAck {
		return nil, errDrop
	}

	sess, pt, err := s.Sessions.Open(env, now)
	if err != nil {
		kind := listener.EvMalformed
		switch {
		case errors.Is(err, session.ErrReplay):
			kind = listener.EvReplay
		case errors.Is(err, session.ErrAuth), errors.Is(err, session.ErrUnknownSession):
			kind = listener.EvAuthFail
		}
		s.log.Debug("frame rejected", "peer", peer, "type", env.Header.Type, "seq", env.Header.Seq, "err", err)
		s.Bus.Publish(listener.Event{Kind: kind, Detail: err.Error()})
		return nil, errDrop
	}

	resp, err := s.route(sess, env.Header.Type, pt, now)
	if err != nil {
		s.log.Warn("route failed", "agent", sess.AgentID, "type", env.Header.Type, "err", err)
		return nil, errDrop
	}
	if resp == nil {
		return nil, nil
	}
	return marshal(resp)
}

func (s *Server) route(sess *session.Session, mt protocol.MsgType, pt []byte, now time.Time) (*protocol.Envelope, error) {
	switch mt {
	case protocol.MsgCheckin:
		return s.onCheckin(sess, pt, now)
	case protocol.MsgResult:
		return s.onResultBatch(sess, pt, now)
	case protocol.MsgAck:
		return s.onAck(sess, pt, now)
	case protocol.MsgPing:
		return s.onPing(sess, pt, now)
	default:
		return nil, fmt.Errorf("server: unexpected %s from agent", mt)
	}
}

func (s *Server) onCheckin(sess *session.Session, pt []byte, now time.Time) (*protocol.Envelope, error) {
	var c protocol.Checkin
	if err := protocol.Decode(pt, &c); err != nil {
		return nil, err
	}
	if len(c.Acks) > 0 {
		s.Tasks.Ack(sess.AgentID, c.Acks, now)
	}
	var rejected []string
	for _, r := range c.Results {
		ok, err := s.Tasks.Complete(sess.AgentID, r, now)
		if !ok {
			rejected = append(rejected, r.TaskID)
			s.log.Warn("result rejected", "agent", sess.AgentID, "task", r.TaskID, "err", err)
			continue
		}
		s.log.Info("result received", "agent", sess.AgentID, "task", r.TaskID, "status", r.Status, "bytes", len(r.Output))
	}
	s.Bus.Publish(listener.Event{
		Kind: listener.EvCheckin, AgentID: sess.AgentID, SessionID: sess.ID,
		Fields: map[string]any{"acks": len(c.Acks), "results": len(c.Results), "rejected": len(rejected)},
	})
	specs := s.Tasks.Poll(sess.AgentID, 2, now)
	ack := protocol.CheckinAck{ServerTimeMS: now.UnixMilli(), Tasks: specs}
	if ctrl := s.popControl(sess.AgentID); ctrl != nil {
		ack.Control = ctrl
		s.log.Info("control queued for delivery", "agent", sess.AgentID, "op", ctrl.Op)
		s.Bus.Publish(listener.Event{Kind: listener.EvControl, AgentID: sess.AgentID, Detail: ctrl.Op})
	}
	return s.Sessions.Seal(sess, protocol.MsgCheckin, ack, now)
}

func (s *Server) onResultBatch(sess *session.Session, pt []byte, now time.Time) (*protocol.Envelope, error) {
	var batch protocol.ResultBatch
	if err := protocol.Decode(pt, &batch); err != nil {
		return nil, err
	}
	var ack protocol.ResultAck
	for _, r := range batch.Results {
		ok, err := s.Tasks.Complete(sess.AgentID, r, now)
		if ok {
			ack.Accepted = append(ack.Accepted, r.TaskID)
		} else {
			ack.Rejected = append(ack.Rejected, r.TaskID)
			s.log.Warn("result rejected", "task", r.TaskID, "err", err)
		}
	}
	return s.Sessions.Seal(sess, protocol.MsgResult, ack, now)
}

func (s *Server) onAck(sess *session.Session, pt []byte, now time.Time) (*protocol.Envelope, error) {
	var a protocol.AckMsg
	if err := protocol.Decode(pt, &a); err != nil {
		return nil, err
	}
	accepted := s.Tasks.Ack(sess.AgentID, a.TaskIDs, now)
	return s.Sessions.Seal(sess, protocol.MsgAck, protocol.AckMsg{TaskIDs: accepted}, now)
}

func (s *Server) onPing(sess *session.Session, pt []byte, now time.Time) (*protocol.Envelope, error) {
	var p protocol.Ping
	if err := protocol.Decode(pt, &p); err != nil {
		return nil, err
	}
	return s.Sessions.Seal(sess, protocol.MsgPing, protocol.PingAck{
		ServerTimeMS: now.UnixMilli(),
		UptimeMS:     int64(time.Since(s.started) / time.Millisecond),
		SessionID:    sess.ID,
		PollHint:     s.Tasks.HasQueued(sess.AgentID),
	}, now)
}

// QueueControl schedules a server-initiated policy change for the next
// check-in from that agent.
func (s *Server) QueueControl(agentID string, c protocol.Control) {
	s.ctrl.Lock()
	s.ctrl.q[agentID] = append(s.ctrl.q[agentID], c)
	s.ctrl.Unlock()
}

func (s *Server) popControl(agentID string) *protocol.Control {
	s.ctrl.Lock()
	defer s.ctrl.Unlock()
	q := s.ctrl.q[agentID]
	if len(q) == 0 {
		return nil
	}
	c := q[0]
	s.ctrl.q[agentID] = q[1:]
	return &c
}

func (s *Server) Stats() map[string]any {
	return map[string]any{
		"sessions": s.Sessions.Count(),
		"tasks":    s.Tasks.Counts(),
		"uptime_s": int(time.Since(s.started).Seconds()),
	}
}

func marshal(e *protocol.Envelope) ([]byte, error) {
	if e == nil {
		return nil, nil
	}
	return e.Marshal()
}
