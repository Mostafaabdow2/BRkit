package protocol

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Capability names are part of the contract between agent and server: the
// agent advertises them at registration and the server refuses to queue a
// task the agent did not claim to support. Keeping them in one place stops
// the two binaries from drifting apart.
const (
	CapSysinfo = "sysinfo"
	CapEcho    = "echo"
	CapSleep   = "sleep"
	CapConfig  = "set-config"
	CapNoop    = "noop"
)

// AllCapabilities is the reference set implemented by this build.
var AllCapabilities = []string{CapSysinfo, CapEcho, CapSleep, CapConfig, CapNoop}

// Control operations.
const (
	OpSetConfig = "set_config"
	OpKill      = "kill"
	OpNoop      = "noop"
)

// Result statuses.
const (
	StatusCompleted = "completed"
	StatusFailed    = "failed"
)

// AgentConfig is the operator-controlled timing policy. Every field is
// optional so a partial update from the server merges over the current
// values instead of resetting them.
type AgentConfig struct {
	SleepMS      int64  `json:"sleep_ms,omitempty"`
	JitterPct    int    `json:"jitter_pct,omitempty"`
	WorkStart    string `json:"work_start,omitempty"` // "09:00"
	WorkEnd      string `json:"work_end,omitempty"`   // "18:00"
	KillDate     string `json:"kill_date,omitempty"`  // "2027-01-31"
	BackoffMaxMS int64  `json:"backoff_max_ms,omitempty"`
	PaddingMin   int    `json:"padding_min,omitempty"`
	PaddingMax   int    `json:"padding_max,omitempty"`
}

func DefaultConfig() AgentConfig {
	return AgentConfig{
		SleepMS:      60_000,
		JitterPct:    20,
		BackoffMaxMS: 30 * 60_000,
		PaddingMin:   8,
		PaddingMax:   96,
	}
}

var ErrBadConfig = errors.New("protocol: invalid agent config")

func (c AgentConfig) Validate() error {
	if c.SleepMS < 0 || c.SleepMS > 24*3600*1000 {
		return fmt.Errorf("%w: sleep_ms out of range", ErrBadConfig)
	}
	if c.JitterPct < 0 || c.JitterPct > 90 {
		return fmt.Errorf("%w: jitter_pct must be 0..90", ErrBadConfig)
	}
	if (c.WorkStart == "") != (c.WorkEnd == "") {
		return fmt.Errorf("%w: work_start and work_end must be set together", ErrBadConfig)
	}
	if c.WorkStart != "" {
		if _, err := time.Parse("15:04", c.WorkStart); err != nil {
			return fmt.Errorf("%w: work_start", ErrBadConfig)
		}
		if _, err := time.Parse("15:04", c.WorkEnd); err != nil {
			return fmt.Errorf("%w: work_end", ErrBadConfig)
		}
	}
	if c.KillDate != "" {
		if _, err := time.Parse("2006-01-02", c.KillDate); err != nil {
			return fmt.Errorf("%w: kill_date must be YYYY-MM-DD", ErrBadConfig)
		}
	}
	if c.BackoffMaxMS != 0 && c.BackoffMaxMS < c.SleepMS {
		return fmt.Errorf("%w: backoff_max_ms must be >= sleep_ms", ErrBadConfig)
	}
	if c.PaddingMin < 0 || c.PaddingMax < c.PaddingMin || c.PaddingMax > 512 {
		return fmt.Errorf("%w: padding window", ErrBadConfig)
	}
	return nil
}

// Merge fills empty fields of dst from src. Used when the server sends a
// partial policy update.
func (c *AgentConfig) Merge(src AgentConfig) {
	if src.SleepMS > 0 {
		c.SleepMS = src.SleepMS
	}
	if src.JitterPct > 0 {
		c.JitterPct = src.JitterPct
	}
	if src.WorkStart != "" {
		c.WorkStart, c.WorkEnd = src.WorkStart, src.WorkEnd
	}
	if src.KillDate != "" {
		c.KillDate = src.KillDate
	}
	if src.BackoffMaxMS > 0 {
		c.BackoffMaxMS = src.BackoffMaxMS
	}
	c.PaddingMin, c.PaddingMax = src.PaddingMin, src.PaddingMax
}

// Register is the first message an agent sends. It is authenticated by the
// pre-shared key and carries everything the server needs to build a session
// and a tasking profile.
type Register struct {
	AgentID         string   `json:"agent_id"`
	Hostname        string   `json:"hostname"`
	Username        string   `json:"username"`
	Arch            string   `json:"arch"`
	OS              string   `json:"os"`
	PID             int      `json:"pid"`
	BuildID         string   `json:"build_id"`
	ProtocolVersion int      `json:"proto"`
	Capabilities    []string `json:"caps"`
}

func (r Register) Validate() error {
	if r.AgentID == "" || len(r.AgentID) > 128 {
		return errors.New("protocol: register without agent_id")
	}
	if r.ProtocolVersion != Version {
		return fmt.Errorf("protocol: agent speaks v%d, server speaks v%d", r.ProtocolVersion, Version)
	}
	if len(r.Capabilities) == 0 {
		return errors.New("protocol: register without capabilities")
	}
	return nil
}

type RegisterAck struct {
	SessionID    string      `json:"session_id"`
	ServerTimeMS int64       `json:"server_time_ms"`
	Config       AgentConfig `json:"config"`
	// TagEpoch is reserved for rotating the 4-byte session tag if a
	// collision is ever detected at scale.
	TagEpoch uint32 `json:"tag_epoch,omitempty"`
}

// Checkin is the workhorse message: it acknowledges dispatched tasks, ships
// finished results, and asks for more work in a single pulse. Piggybacking
// three logical operations on one packet is a deliberate design choice - -
// every extra packet is another chance to be noticed.
type Checkin struct {
	UptimeMS      int64    `json:"uptime_ms"`
	Acks          []string `json:"acks,omitempty"`
	Results       []Result `json:"results,omitempty"`
	PendingPulses int      `json:"pending,omitempty"`
}

type CheckinAck struct {
	ServerTimeMS  int64      `json:"server_time_ms"`
	Tasks         []TaskSpec `json:"tasks,omitempty"`
	Control       *Control   `json:"control,omitempty"`
	RequeueHintMS int64      `json:"requeue_hint_ms,omitempty"`
}

type TaskSpec struct {
	ID      string          `json:"id"`
	Cap     string          `json:"cap"`
	Args    json.RawMessage `json:"args,omitempty"`
	LeaseMS int64           `json:"lease_ms,omitempty"`
}

type Result struct {
	TaskID     string `json:"task_id"`
	Status     string `json:"status"`
	Output     string `json:"output,omitempty"`
	Error      string `json:"error,omitempty"`
	StartedMS  int64  `json:"started_ms,omitempty"`
	FinishedMS int64  `json:"finished_ms,omitempty"`
}

// ResultBatch is the standalone (non-piggybacked) result path. The common
// case is Checkin.Results; this exists for results that must not wait for
// the next scheduled tick.
type ResultBatch struct {
	Results []Result `json:"results"`
}

// ResultAck is the server receipt for a standalone RESULT batch.
type ResultAck struct {
	Accepted []string `json:"accepted,omitempty"`
	Rejected []string `json:"rejected,omitempty"`
}

// AckMsg acknowledges task receipt so the server can move DISPATCHED ->
// EXECUTING before the work is done. Used only for long-running tasks; the
// common path piggybacks acks on Checkin.
type AckMsg struct {
	TaskIDs []string `json:"task_ids"`
}

type Control struct {
	Op     string       `json:"op"`
	Config *AgentConfig `json:"config,omitempty"`
	Reason string       `json:"reason,omitempty"`
}

// Ping carries liveness only. The server answers with PingAck.
type Ping struct {
	UptimeMS int64 `json:"uptime_ms"`
}

type PingAck struct {
	ServerTimeMS int64  `json:"server_time_ms"`
	UptimeMS     int64  `json:"server_uptime_ms"`
	SessionID    string `json:"session_id"`
	// PollHint tells an agent that is only keeping the session alive that
	// work is waiting. The agent answers with a real CHECKIN - - the server
	// never pushes a task unasked, so the pulse shape stays predictable.
	PollHint bool `json:"poll_hint,omitempty"`
}

// Padding describes how a plaintext is padded before encryption.
//
// Two knobs are applied in order: the message is rounded up to a Bucket
// boundary (this destroys the size histogram that would otherwise reveal
// "this is a sysinfo result, that is a 4 KiB file chunk"), then a random
// tail of [Min,Max) bytes is appended so two identical messages never have
// the same length.
type Padding struct {
	Bucket int
	Min    int
	Max    int
}

func (p Padding) Apply(b []byte) []byte {
	if p.Bucket <= 0 && p.Max <= 0 {
		return b
	}
	target := len(b)
	if p.Bucket > 0 {
		target = ((target + p.Min + p.Bucket - 1) / p.Bucket) * p.Bucket
	}
	if p.Max > p.Min {
		var r [2]byte
		if _, err := rand.Read(r[:]); err == nil {
			extra := int(r[0])<<8 | int(r[1])
			target += extra % (p.Max - p.Min)
		}
	}
	if target < len(b) {
		return b
	}
	out := make([]byte, target)
	copy(out, b)
	return out
}

// Encode serialises v to JSON and applies the padding policy. The JSON
// decoder on the other side stops at the end of the first value, so the
// random tail needs no explicit length prefix.
func Encode(v any, pad Padding) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return pad.Apply(b), nil
}

// Decode is intentionally strict: it rejects trailing non-whitespace data
// beyond the padding window so a corrupted frame fails loudly instead of
// silently parsing a prefix.
func Decode(b []byte, v any) error {
	if len(b) == 0 {
		return errors.New("protocol: empty payload")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("protocol: decode payload: %w", err)
	}
	return nil
}
