package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"brkit/internal/protocol"
)

// Transport moves one logical message through DNS and back.
//
// One message = N queries (one per chunk). The server answers each chunk with
// an empty NOERROR and only the final chunk with the response, so a chunked
// upload costs N round trips but never needs a separate "are you done?" call.
type Transport struct {
	Server  string
	Domain  string
	Timeout time.Duration
	Retries int
	Log     *slog.Logger
}

var (
	ErrNoResponse = errors.New("agent: no response")
	ErrTruncated  = errors.New("agent: response truncated (TC=1)")
	ErrTooLarge   = errors.New("agent: message does not fit transport limits")
)

func NewTransport(server, domain string, log *slog.Logger) *Transport {
	if log == nil {
		log = slog.Default()
	}
	return &Transport{Server: server, Domain: domain, Timeout: 3 * time.Second, Retries: 2, Log: log}
}

func (t *Transport) Exchange(ctx context.Context, payload []byte) ([]byte, error) {
	per := protocol.MaxDataPerQuery(t.Domain)
	chunks := protocol.SplitPayload(payload, per)
	if chunks == nil || len(chunks) > protocol.MaxChunks {
		return nil, ErrTooLarge
	}
	msgID := protocol.NewMsgID()
	conn, err := net.DialTimeout("udp", t.Server, t.Timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	var last []byte
	for i, chunk := range chunks {
		qname, err := protocol.BuildQName(protocol.ChunkHeader{
			Version: protocol.Version,
			MsgID:   msgID,
			Index:   uint8(i),
			Total:   uint8(len(chunks)),
		}, chunk, t.Domain)
		if err != nil {
			return nil, err
		}
		resp, err := t.roundTrip(ctx, conn, qname)
		if err != nil {
			return nil, err
		}
		if len(resp) > 0 {
			last = resp
		}
	}
	return last, nil
}

func (t *Transport) roundTrip(ctx context.Context, conn net.Conn, qname string) ([]byte, error) {
	id := protocol.NewMsgID()
	query, err := protocol.BuildQuery(id, qname, protocol.TypeTXT, 1232)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for attempt := 0; attempt <= t.Retries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		deadline := time.Now().Add(t.Timeout)
		_ = conn.SetDeadline(deadline)
		if _, err := conn.Write(query); err != nil {
			lastErr = err
			continue
		}
		buf := make([]byte, 1500)
		n, err := conn.Read(buf)
		if err != nil {
			lastErr = err
			continue
		}
		r, err := protocol.ParseResponse(buf[:n])
		if err != nil {
			lastErr = err
			continue
		}
		if r.ID != id {
			lastErr = fmt.Errorf("agent: dns id mismatch")
			continue
		}
		if r.RCode != 0 {
			return nil, fmt.Errorf("agent: dns rcode %d", r.RCode)
		}
		if r.TC {
			return nil, ErrTruncated
		}
		out, err := protocol.UnpackTXT(r.TXT)
		if err != nil {
			lastErr = err
			continue
		}
		return out, nil
	}
	if lastErr == nil {
		lastErr = ErrNoResponse
	}
	return nil, fmt.Errorf("%w: %v", ErrNoResponse, lastErr)
}
