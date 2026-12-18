// Package task implements the tasking model: a state machine with leases,
// explicit transitions and a historical record of every move.
//
// The point of a state machine instead of a queue is accountability. When
// something goes wrong three days into an engagement, the question is never
// "was it sent?" but "who had it, when, and what did they say happened?".
// Each task answers that from its own history.
package task

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

type State string

const (
	Queued     State = "QUEUED"     // sitting in the server queue, never sent
	Dispatched State = "DISPATCHED" // handed to the agent in a pulse, lease running
	Executing  State = "EXECUTING"  // agent acknowledged, work in progress
	Completed  State = "COMPLETED"  // finished with a result
	Failed     State = "FAILED"     // finished with an error, or gave up
	TimedOut   State = "TIMEOUT"    // lease expired without a word from the agent
)

func (s State) Terminal() bool { return s == Completed || s == Failed }

// allowed encodes the legal moves. Everything not listed here is a bug, not
// an edge case: the dispatcher refuses to guess.
var allowed = map[State]map[State]bool{
	Queued: {
		Dispatched: true,
		Failed:     true, // rejected before dispatch (capability not permitted)
	},
	Dispatched: {
		Executing: true,
		Completed: true, // a result may arrive without a separate ACK
		Failed:    true,
		TimedOut:  true,
	},
	Executing: {
		Completed: true,
		Failed:    true,
		TimedOut:  true,
	},
	TimedOut: {
		Queued: true, // retry
		Failed: true, // attempts exhausted
	},
	Completed: {},
	Failed:    {},
}

var ErrBadTransition = errors.New("task: illegal state transition")

type Transition struct {
	From   State     `json:"from"`
	To     State     `json:"to"`
	At     time.Time `json:"at"`
	Reason string    `json:"reason,omitempty"`
}

type Task struct {
	ID        string          `json:"id"`
	AgentID   string          `json:"agent_id"`
	Cap       string          `json:"cap"`
	Args      json.RawMessage `json:"args,omitempty"`
	State     State           `json:"state"`
	Attempts  int             `json:"attempts"`
	MaxAttempts int           `json:"max_attempts"`
	LeaseID   string          `json:"lease_id,omitempty"`
	LeaseUntil time.Time      `json:"lease_until,omitempty"`
	Output    string          `json:"output,omitempty"`
	Error     string          `json:"error,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
	History   []Transition    `json:"history,omitempty"`
}

// move applies one transition. Callers must hold the dispatcher lock.
func (t *Task) move(to State, at time.Time, reason string) error {
	if t.State == to {
		return nil
	}
	if !allowed[t.State][to] {
		return fmt.Errorf("%w: %s -> %s", ErrBadTransition, t.State, to)
	}
	t.History = append(t.History, Transition{From: t.State, To: to, At: at, Reason: reason})
	t.State = to
	t.UpdatedAt = at
	return nil
}

// Clone returns a deep copy so callers can serialise without holding the
// dispatcher lock.
func (t *Task) Clone() Task {
	c := *t
	c.History = append([]Transition(nil), t.History...)
	if t.Args != nil {
		c.Args = append(json.RawMessage(nil), t.Args...)
	}
	return c
}
