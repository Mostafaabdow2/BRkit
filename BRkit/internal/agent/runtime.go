package agent

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"brkit/internal/protocol"
)

// Runtime is the beacon loop: handshake, then a tick that carries
// acknowledgements, results and a poll in one packet.
//
// The loop is deliberately thin. Timing decisions live in Policy, wire
// decisions live in Client, execution lives in Executor. When something
// misbehaves you know which of the three to open.
type Runtime struct {
	Client *Client
	Exec   *Executor
	Log    *slog.Logger
	Policy Policy

	// DropFirst simulates one lost dispatch, to exercise the server's lease
	// timeout and requeue path. It is a lab knob, not agent behaviour.
	DropFirst bool
	MaxTicks  int
	// Eager sends a follow-up check-in immediately after finishing work
	// instead of waiting for the next scheduled tick.
	Eager bool
	// AckEarly acknowledges tasks in a separate pulse before executing them,
	// which is how a long-running task keeps its lease alive.
	AckEarly bool

	dropped bool
}

func (r *Runtime) Run(ctx context.Context) error {
	if _, err := r.handshake(ctx); err != nil {
		return err
	}
	var (
		acks     []string
		results  []protocol.Result
		failures int
		idle     int
		tick     int
	)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if r.MaxTicks > 0 && tick >= r.MaxTicks {
			r.Log.Info("tick budget reached, exiting")
			return nil
		}
		next, ok := r.Policy.NextAfter(time.Now(), failures)
		if !ok {
			r.Log.Info("kill date reached, beacon stops")
			return nil
		}
		wait := time.Until(next)
		r.Log.Debug("sleeping", "for", wait.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		tick++

		// Liveness-only pulse when there is nothing to say for a while.
		if len(acks) == 0 && len(results) == 0 && idle >= 3 {
			pong, err := r.Client.Ping(ctx, protocol.Ping{UptimeMS: uptimeMS()})
			if err != nil {
				failures++
				r.Log.Warn("ping failed", "err", err, "failures", failures)
				continue
			}
			failures = 0
			idle++
			r.Log.Info("pulse", "n", tick, "type", "PING",
				"server_time_ms", pong.ServerTimeMS, "poll_hint", pong.PollHint)
			if pong.PollHint {
				// Work is waiting: turn the keep-alive into a real poll.
				resp, err := r.Client.Checkin(ctx, protocol.Checkin{UptimeMS: uptimeMS()})
				if err == nil {
					idle = 0
					if resp.Control != nil {
						if stop := r.applyControl(resp.Control); stop {
							return nil
						}
					}
					r.runTasks(ctx, resp.Tasks, &results)
				}
			}
			continue
		}

		resp, err := r.Client.Checkin(ctx, protocol.Checkin{
			UptimeMS: uptimeMS(),
			Acks:     acks,
			Results:  results,
		})
		if err != nil {
			failures++
			idle++
			r.Log.Warn("checkin failed", "err", err, "failures", failures,
				"next_backoff_s", r.Policy.Delay(failures, 0.5).Seconds())
			continue
		}
		failures = 0
		acks, results = nil, nil

		if resp.Control != nil {
			if stop := r.applyControl(resp.Control); stop {
				r.Log.Info("kill control received, exiting")
				return nil
			}
		}
		r.Log.Info("pulse", "n", tick, "type", "CHECKIN",
			"tasks", len(resp.Tasks), "control", resp.Control != nil)

		r.runTasks(ctx, resp.Tasks, &results)

		if r.Eager && len(results) > 0 {
			resp2, err := r.Client.Checkin(ctx, protocol.Checkin{UptimeMS: uptimeMS(), Results: results})
			if err == nil {
				results = nil
				if resp2.Control != nil {
					if stop := r.applyControl(resp2.Control); stop {
						return nil
					}
				}
				r.runTasks(ctx, resp2.Tasks, &results)
			}
		}
		if resp.Tasks == nil {
			idle++
		} else {
			idle = 0
		}
	}
}

func (r *Runtime) runTasks(ctx context.Context, tasks []protocol.TaskSpec, results *[]protocol.Result) {
	if r.AckEarly && len(tasks) > 0 {
		ids := make([]string, 0, len(tasks))
		for _, t := range tasks {
			ids = append(ids, t.ID)
		}
		if err := r.Client.SendAck(ctx, ids); err != nil {
			r.Log.Warn("early ack failed", "err", err)
		} else {
			r.Log.Info("acknowledged", "tasks", ids)
		}
	}
	for _, spec := range tasks {
		if r.DropFirst && !r.dropped {
			r.dropped = true
			r.Log.Warn("dropping dispatch on purpose (lease-timeout demo)", "task", spec.ID)
			continue
		}
		r.Log.Info("executing", "task", spec.ID, "cap", spec.Cap)
		res := r.Exec.Run(ctx, spec)
		r.Log.Info("result", "task", res.TaskID, "status", res.Status,
			"output_bytes", len(res.Output), "err", res.Error)
		*results = append(*results, res)
	}
}

func (r *Runtime) applyControl(c *protocol.Control) (stop bool) {
	switch c.Op {
	case protocol.OpKill:
		return true
	case protocol.OpSetConfig:
		if c.Config == nil {
			return false
		}
		cur := r.Client.Config()
		cur.Merge(*c.Config)
		p, err := PolicyFrom(cur)
		if err != nil {
			r.Log.Warn("control rejected", "err", err)
			return false
		}
		r.Policy = p
		r.Exec.SetConfig(cur)
		r.Log.Info("policy updated by server",
			"sleep_ms", cur.SleepMS, "jitter_pct", cur.JitterPct,
			"work", cur.WorkStart+"-"+cur.WorkEnd, "kill", cur.KillDate)
	}
	return false
}

func (r *Runtime) handshake(ctx context.Context) (*protocol.RegisterAck, error) {
	backoff := time.Second
	for attempt := 1; ; attempt++ {
		ack, err := r.Client.Register(ctx)
		if err == nil {
			cfg := ack.Config
			p, perr := PolicyFrom(cfg)
			if perr != nil {
				return nil, perr
			}
			r.Policy = p
			r.Exec.SetConfig(cfg)
			r.Log.Info("registered",
				"session", ack.SessionID,
				"sleep_ms", cfg.SleepMS,
				"jitter_pct", cfg.JitterPct,
				"kill_date", cfg.KillDate,
			)
			return ack, nil
		}
		if errors.Is(err, context.Canceled) {
			return nil, err
		}
		r.Log.Warn("registration failed", "attempt", attempt, "err", err, "retry_in", backoff)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

func uptimeMS() int64 { return time.Since(processStart).Milliseconds() }

var processStart = time.Now()
