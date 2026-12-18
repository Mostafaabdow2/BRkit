// Package listener contains the transport edge: a DNS server that knows
// nothing about tasks, sessions or crypto, plus a tiny event bus that the
// rest of the system uses for observability.
//
// Keeping the socket loop ignorant of the protocol is what makes a second
// transport (HTTPS, SMB, a named pipe) a new file rather than a refactor.
package listener

import (
	"sync"
	"time"
)

type Kind string

const (
	EvMalformed     Kind = "malformed"
	EvFrame         Kind = "frame"
	EvSessionOpen   Kind = "session.open"
	EvSessionClose  Kind = "session.close"
	EvAuthFail      Kind = "auth.fail"
	EvReplay        Kind = "auth.replay"
	EvTaskChange    Kind = "task.change"
	EvCheckin       Kind = "agent.checkin"
	EvControl       Kind = "server.control"
)

type Event struct {
	At        time.Time      `json:"at"`
	Kind      Kind           `json:"kind"`
	AgentID   string         `json:"agent_id,omitempty"`
	SessionID string         `json:"session_id,omitempty"`
	TaskID    string         `json:"task,omitempty"`
	Detail    string         `json:"detail,omitempty"`
	Fields    map[string]any `json:"fields,omitempty"`
}

// Bus is a fan-out with non-blocking delivery: a slow subscriber loses
// events instead of stalling the data path. For an audit trail that is the
// right trade-off - - the wire protocol must never wait on a log consumer.
type Bus struct {
	mu   sync.RWMutex
	subs []chan Event
}

func NewBus() *Bus { return &Bus{} }

func (b *Bus) Subscribe(buf int) (<-chan Event, func()) {
	if buf <= 0 {
		buf = 256
	}
	ch := make(chan Event, buf)
	b.mu.Lock()
	b.subs = append(b.subs, ch)
	idx := len(b.subs) - 1
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if idx < len(b.subs) {
			close(b.subs[idx])
			b.subs = append(b.subs[:idx], b.subs[idx+1:]...)
		}
	}
}

func (b *Bus) Publish(e Event) {
	if e.At.IsZero() {
		e.At = time.Now()
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, ch := range b.subs {
		select {
		case ch <- e:
		default:
		}
	}
}
