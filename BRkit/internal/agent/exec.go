package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"runtime"
	"sync"
	"time"

	"brkit/internal/protocol"
)

// Executor runs capabilities advertised by the agent.
//
// SCOPE NOTE, deliberately explicit: this reference build ships only
// non-destructive capabilities (sysinfo, echo, sleep, set-config, noop).
// There is no shell, no process spawn, no file transfer. That is not an
// oversight in the protocol - - the protocol is capability-agnostic and the
// executor is the only place that would need to change. Keeping the
// reference build inert means the wire format, crypto and tasking model can
// be reviewed, fuzzed and demoed without shipping a weapon, and a sanctioned
// engagement build can add capabilities behind its own review process.
type Executor struct {
	AgentID string

	// ApplyConfig is wired by the runtime so a set-config task can change
	// the beacon policy in place.
	ApplyConfig func(protocol.AgentConfig) (protocol.AgentConfig, error)

	mu       sync.RWMutex
	cfg      protocol.AgentConfig
	started  time.Time
	hostname string
	username string
}

func NewExecutor(agentID string, cfg protocol.AgentConfig) *Executor {
	host, _ := os.Hostname()
	name := os.Getenv("USER")
	if u, err := user.Current(); err == nil && u.Username != "" {
		name = u.Username
	}
	return &Executor{
		AgentID:  agentID,
		cfg:      cfg,
		started:  time.Now(),
		hostname: host,
		username: name,
	}
}

func (e *Executor) Capabilities() []string { return append([]string(nil), protocol.AllCapabilities...) }

func (e *Executor) Run(ctx context.Context, spec protocol.TaskSpec) protocol.Result {
	start := time.Now()
	res := protocol.Result{TaskID: spec.ID, StartedMS: start.UnixMilli()}
	out, err := e.dispatch(ctx, spec)
	res.FinishedMS = time.Now().UnixMilli()
	if err != nil {
		res.Status = protocol.StatusFailed
		res.Error = err.Error()
		return res
	}
	res.Status = protocol.StatusCompleted
	res.Output = out
	return res
}

func (e *Executor) dispatch(ctx context.Context, spec protocol.TaskSpec) (string, error) {
	switch spec.Cap {
	case protocol.CapNoop:
		return `{"ok":true}`, nil
	case protocol.CapSysinfo:
		return e.sysinfo()
	case protocol.CapEcho:
		return e.echo(spec.Args)
	case protocol.CapSleep:
		return e.sleep(ctx, spec.Args)
	case protocol.CapConfig:
		return e.setConfig(spec.Args)
	default:
		return "", fmt.Errorf("unsupported capability %q", spec.Cap)
	}
}

func (e *Executor) sysinfo() (string, error) {
	e.mu.RLock()
	cfg := e.cfg
	e.mu.RUnlock()
	info := map[string]any{
		"agent_id":  e.AgentID,
		"hostname":  e.hostname,
		"username":  e.username,
		"os":        runtime.GOOS,
		"arch":      runtime.GOARCH,
		"pid":       os.Getpid(),
		"uptime_ms": time.Since(e.started).Milliseconds(),
		"config":    cfg,
	}
	b, err := json.Marshal(info)
	return string(b), err
}

func (e *Executor) echo(args json.RawMessage) (string, error) {
	if len(args) == 0 {
		return `{"text":""}`, nil
	}
	var s string
	if err := json.Unmarshal(args, &s); err == nil {
		return s, nil
	}
	var obj struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(args, &obj); err != nil {
		return "", fmt.Errorf("echo: bad args: %w", err)
	}
	return obj.Text, nil
}

func (e *Executor) sleep(ctx context.Context, args json.RawMessage) (string, error) {
	var obj struct {
		MS int64 `json:"ms"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &obj); err != nil {
			return "", fmt.Errorf("sleep: bad args: %w", err)
		}
	}
	if obj.MS <= 0 {
		obj.MS = 1000
	}
	if obj.MS > 30_000 {
		obj.MS = 30_000
	}
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-time.After(time.Duration(obj.MS) * time.Millisecond):
	}
	return fmt.Sprintf(`{"slept_ms":%d}`, obj.MS), nil
}

func (e *Executor) setConfig(args json.RawMessage) (string, error) {
	if e.ApplyConfig == nil {
		return "", errors.New("set-config: not supported by this build")
	}
	var partial protocol.AgentConfig
	if len(args) > 0 {
		if err := json.Unmarshal(args, &partial); err != nil {
			return "", fmt.Errorf("set-config: bad args: %w", err)
		}
	}
	merged, err := e.ApplyConfig(partial)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(merged)
	return string(b), err
}

func (e *Executor) SetConfig(cfg protocol.AgentConfig) {
	e.mu.Lock()
	e.cfg = cfg
	e.mu.Unlock()
}
