package task

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"brkit/internal/protocol"
)

var (
	ErrUnsupportedCap = errors.New("task: capability not permitted")
	ErrNotFound       = errors.New("task: not found")
	ErrTerminal       = errors.New("task: already finished")
)

// Dispatcher owns every task on the server side.
//
// Tasks are keyed by *agent id*, not session id. An agent that re-registers
// (restart, DHCP change, new transport) keeps its queue, which is the
// behaviour an operator expects: "the box came back, where were we?".
type Dispatcher struct {
	mu       sync.Mutex
	byID     map[string]*Task
	queues   map[string][]*Task
	leaseTTL time.Duration
	execTTL  time.Duration
	maxTries int
	capCheck func(agentID, capability string) bool
	log      *slog.Logger
	now      func() time.Time
	pulse    map[string]uint64
}

type Options struct {
	LeaseTTL    time.Duration // DISPATCHED without an ACK -> TIMEOUT
	ExecTTL     time.Duration // EXECUTING without a result -> TIMEOUT
	MaxAttempts int
}

func DefaultOptions() Options {
	return Options{LeaseTTL: 90 * time.Second, ExecTTL: 5 * time.Minute, MaxAttempts: 3}
}

func NewDispatcher(opts Options, capCheck func(agentID, capability string) bool, log *slog.Logger) *Dispatcher {
	if opts.LeaseTTL <= 0 {
		opts.LeaseTTL = 90 * time.Second
	}
	if opts.ExecTTL <= 0 {
		opts.ExecTTL = 5 * time.Minute
	}
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = 3
	}
	if log == nil {
		log = slog.Default()
	}
	return &Dispatcher{
		byID:     map[string]*Task{},
		queues:   map[string][]*Task{},
		leaseTTL: opts.LeaseTTL,
		execTTL:  opts.ExecTTL,
		maxTries: opts.MaxAttempts,
		capCheck: capCheck,
		log:      log,
		now:      time.Now,
		pulse:    map[string]uint64{},
	}
}

func (d *Dispatcher) Enqueue(agentID, capability string, args json.RawMessage) (*Task, error) {
	if agentID == "" || capability == "" {
		return nil, fmt.Errorf("task: agent and capability are required")
	}
	if d.capCheck != nil && !d.capCheck(agentID, capability) {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedCap, capability)
	}
	now := d.now()
	t := &Task{
		ID:          newTaskID(),
		AgentID:     agentID,
		Cap:         capability,
		Args:        args,
		State:       Queued,
		MaxAttempts: d.maxTries,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	d.mu.Lock()
	d.byID[t.ID] = t
	d.queues[agentID] = append(d.queues[agentID], t)
	d.mu.Unlock()
	d.emit(t, "enqueued")
	return &Task{ID: t.ID, AgentID: agentID, Cap: capability, State: Queued}, nil
}

// Poll hands out up to max queued tasks, converting them to DISPATCHED with
// a lease. A task that is already in flight is never handed out twice.
func (d *Dispatcher) Poll(agentID string, max int, now time.Time) []protocol.TaskSpec {
	if max <= 0 {
		max = 1
	}
	var out []protocol.TaskSpec
	d.mu.Lock()
	for _, t := range d.queues[agentID] {
		if len(out) >= max {
			break
		}
		if t.State != Queued {
			continue
		}
		if err := t.move(Dispatched, now, "dispatched in poll"); err != nil {
			d.log.Warn("task transition failed", "task", t.ID, "err", err)
			continue
		}
		t.Attempts++
		t.LeaseID = newLeaseID()
		t.LeaseUntil = now.Add(d.leaseTTL)
		out = append(out, protocol.TaskSpec{
			ID:      t.ID,
			Cap:     t.Cap,
			Args:    t.Args,
			LeaseMS: int64(d.leaseTTL / time.Millisecond),
		})
		d.emit(t, "dispatched")
	}
	d.mu.Unlock()
	return out
}

func (d *Dispatcher) Ack(agentID string, ids []string, now time.Time) (accepted []string) {
	d.mu.Lock()
	for _, id := range ids {
		t := d.byID[id]
		if t == nil || t.AgentID != agentID {
			continue
		}
		if t.State != Dispatched {
			// Late ack after a timeout requeue: harmless, ignore, the task
			// will be re-delivered or already finished.
			continue
		}
		if err := t.move(Executing, now, "agent acknowledged"); err != nil {
			continue
		}
		t.LeaseUntil = now.Add(d.execTTL)
		accepted = append(accepted, id)
		d.emit(t, "acknowledged")
	}
	d.mu.Unlock()
	return accepted
}

// Complete records a result. A result is accepted from DISPATCHED as well as
// EXECUTING: if the ACK was lost in flight the work still happened.
func (d *Dispatcher) Complete(agentID string, r protocol.Result, now time.Time) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	t := d.byID[r.TaskID]
	if t == nil || t.AgentID != agentID {
		return false, ErrNotFound
	}
	if t.State.Terminal() {
		return false, ErrTerminal
	}
	to := Completed
	reason := "result received"
	if r.Status != protocol.StatusCompleted {
		to = Failed
		reason = "agent reported failure"
	}
	if err := t.move(to, now, reason); err != nil {
		return false, err
	}
	t.Output = r.Output
	t.Error = r.Error
	d.emit(t, "finished")
	return true, nil
}

// Reap expires leases. A timed-out task either goes back to the queue (up to
// MaxAttempts) or is marked FAILED, so nothing silently disappears.
func (d *Dispatcher) Reap(now time.Time) {
	d.mu.Lock()
	for _, t := range d.byID {
		if t.State != Dispatched && t.State != Executing {
			continue
		}
		if now.Before(t.LeaseUntil) {
			continue
		}
		prev := t.State
		if err := t.move(TimedOut, now, "lease expired"); err != nil {
			continue
		}
		d.log.Warn("task lease expired", "task", t.ID, "agent", t.AgentID, "state", string(prev), "attempts", t.Attempts)
		if t.Attempts < t.MaxAttempts {
			if err := t.move(Queued, now, "requeued after timeout"); err == nil {
				t.LeaseID = ""
				d.emit(t, "requeued")
				continue
			}
		}
		_ = t.move(Failed, now, "attempts exhausted")
		d.emit(t, "timed out")
	}
	d.mu.Unlock()
}

// Pulse advances a per-agent counter used to decide when to deliver a
// CONTROL frame (e.g. every 5th check-in). Kept here because it is tasking
// policy, not transport state.
func (d *Dispatcher) Pulse(agentID string) uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pulse[agentID]++
	return d.pulse[agentID]
}

func (d *Dispatcher) Get(id string) (Task, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	t := d.byID[id]
	if t == nil {
		return Task{}, false
	}
	return t.Clone(), true
}

func (d *Dispatcher) ForAgent(agentID string) []Task {
	d.mu.Lock()
	defer d.mu.Unlock()
	src := d.queues[agentID]
	out := make([]Task, 0, len(src))
	for _, t := range src {
		out = append(out, t.Clone())
	}
	return out
}

// HasQueued reports whether an agent has work waiting. Used to answer a PING
// with a wake-up hint.
func (d *Dispatcher) HasQueued(agentID string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, t := range d.queues[agentID] {
		if t.State == Queued {
			return true
		}
	}
	return false
}

func (d *Dispatcher) Counts() map[State]int {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := map[State]int{}
	for _, t := range d.byID {
		out[t.State]++
	}
	return out
}

func (d *Dispatcher) emit(t *Task, what string) {
	d.log.Info("task "+what,
		"task", t.ID,
		"agent", t.AgentID,
		"cap", t.Cap,
		"state", string(t.State),
		"attempt", t.Attempts,
	)
}

func newTaskID() string {
	var b [5]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("t-%d", time.Now().UnixNano())
	}
	return "t-" + hex.EncodeToString(b[:])
}

func newLeaseID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "l-0"
	}
	return "l-" + hex.EncodeToString(b[:])
}
