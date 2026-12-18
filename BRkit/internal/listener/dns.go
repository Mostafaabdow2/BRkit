package listener

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"runtime/debug"
	"time"

	"brkit/internal/protocol"
)

// Frame is what the transport hands upward: where the packet came from and
// what it asked. Still DNS-shaped, not yet protocol-shaped.
type Frame struct {
	Peer    string
	QName   string
	QType   uint16
	UDPSize uint16
}

// Handler is the seam between transport and protocol.
//
// Returning (nil, nil) means "valid but not complete yet, answer empty".
// Returning (nil, err) means "drop silently" - - a tunnel endpoint should not
// be an oracle that explains why it rejected a packet.
type Handler interface {
	HandleFrame(ctx context.Context, f Frame) ([]byte, error)
}

type Server struct {
	Addr    string
	Handler Handler
	Log     *slog.Logger
	UDPSize uint16 // advertised to clients, clamped by their own EDNS0 size

	conn *net.UDPConn
}

func NewServer(addr string, h Handler, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	return &Server{Addr: addr, Handler: h, Log: log, UDPSize: 1232}
}

func (s *Server) Listen() error {
	addr, err := net.ResolveUDPAddr("udp", s.Addr)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	s.conn = conn
	return nil
}

func (s *Server) LocalAddr() net.Addr {
	if s.conn == nil {
		return nil
	}
	return s.conn.LocalAddr()
}

// Serve reads packets until the context is cancelled. Each packet is handled
// on its own goroutine because a chunked message arrives as several
// concurrent queries; the assembler upstream is responsible for ordering.
func (s *Server) Serve(ctx context.Context) error {
	if s.conn == nil {
		if err := s.Listen(); err != nil {
			return err
		}
	}
	buf := make([]byte, 1500)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		_ = s.conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, addr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			s.Log.Warn("listener read", "err", err)
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go s.dispatch(ctx, pkt, addr)
	}
}

func (s *Server) dispatch(ctx context.Context, pkt []byte, addr *net.UDPAddr) {
	defer func() {
		if r := recover(); r != nil {
			s.Log.Error("listener panic", "panic", r, "stack", string(debug.Stack()))
		}
	}()

	q, err := protocol.ParseQuery(pkt)
	if err != nil {
		s.Log.Debug("bad dns query", "peer", addr.String(), "err", err)
		return
	}
	if q.Type != protocol.TypeTXT {
		// A and AAAA are answered empty so the name looks like a dead
		// decorative host rather than a black hole.
		s.reply(q, nil, addr)
		return
	}
	f := Frame{Peer: addr.String(), QName: q.Name, QType: q.Type, UDPSize: q.UDPSize}
	payload, err := s.Handler.HandleFrame(ctx, f)
	if err != nil {
		return // silent drop: no oracle
	}
	s.reply(q, payload, addr)
}

func (s *Server) reply(q *protocol.Query, payload []byte, addr *net.UDPAddr) {
	out, err := protocol.BuildResponse(q, payload, s.UDPSize)
	if err != nil {
		s.Log.Debug("build response", "err", err)
		return
	}
	if _, err := s.conn.WriteToUDP(out, addr); err != nil {
		s.Log.Debug("write response", "err", err)
	}
}

func (s *Server) Close() error {
	if s.conn != nil {
		return s.conn.Close()
	}
	return nil
}
