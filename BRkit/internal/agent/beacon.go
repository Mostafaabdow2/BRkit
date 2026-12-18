package agent

import (
	"fmt"
	"math/rand"
	"time"

	"brkit/internal/protocol"
)

// Policy is the beacon timing policy. It is a pure value object: no clocks,
// no I/O, so every rule below is unit-testable with a fake "now".
//
// The three ideas that matter:
//
//  1. Sleep + jitter. Uniform jitter around the sleep value breaks the
//     periodicity that a blue team can detect with a simple autocorrelation.
//     Jitter is applied multiplicatively, not additively, so the mean sleep
//     stays put.
//  2. Backoff. Consecutive failures double the interval up to a cap. This is
//     politeness as much as stealth: a dead C2 should not hammer the target's
//     resolver and light up the network team's dashboards.
//  3. Working hours and kill date. An implant that calls home at 03:00 on a
//     workstation that is switched off at night is a fingerprint. A kill date
//     is an operational safety belt: the engagement ends, the beacon stops.
type Policy struct {
	Sleep      time.Duration
	Jitter     float64 // 0..0.9, fraction of Sleep
	WorkStart  string  // "09:00", empty = always
	WorkEnd    string
	KillDate   time.Time // zero = no kill date
	BackoffMax time.Duration
	Padding    protocol.Padding
}

func (p Policy) KillPassed(now time.Time) bool {
	return !p.KillDate.IsZero() && now.After(p.KillDate)
}

func parseHM(s string) (int, error) {
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, err
	}
	return t.Hour()*60 + t.Minute(), nil
}

// InWorkHours reports whether now falls inside the configured window. A
// window whose start is after its end is treated as overnight (22:00-06:00),
// which is the common case for "quiet hours" policies.
func (p Policy) InWorkHours(now time.Time) bool {
	if p.WorkStart == "" || p.WorkEnd == "" {
		return true
	}
	start, err1 := parseHM(p.WorkStart)
	end, err2 := parseHM(p.WorkEnd)
	if err1 != nil || err2 != nil {
		return true
	}
	if start == end {
		return true
	}
	cur := now.Hour()*60 + now.Minute()
	if start < end {
		return cur >= start && cur < end
	}
	return cur >= start || cur < end
}

func (p Policy) nextWorkStart(now time.Time) time.Time {
	start, err := parseHM(p.WorkStart)
	if err != nil {
		return now
	}
	end, err := parseHM(p.WorkEnd)
	if err != nil {
		return now
	}
	cur := now.Hour()*60 + now.Minute()
	y, m, d := now.Date()
	cand := time.Date(y, m, d, start/60, start%60, 0, 0, now.Location())
	if start < end {
		if cur < start {
			return cand
		}
		return cand.AddDate(0, 0, 1)
	}
	// Overnight window: inside is [start,24h) U [0,end).
	if cur >= start || cur < end {
		return now
	}
	return cand
}

// Delay returns the next interval for a given failure count and a uniform
// random u in [0,1). Kept separate from NextAfter so tests can pin u.
func (p Policy) Delay(failures int, u float64) time.Duration {
	base := p.Sleep
	for i := 0; i < failures; i++ {
		base *= 2
		if p.BackoffMax > 0 && base >= p.BackoffMax {
			base = p.BackoffMax
			break
		}
	}
	if base <= 0 {
		base = time.Second
	}
	jitter := 1 + p.Jitter*(2*u-1)
	d := time.Duration(float64(base) * jitter)
	if d < time.Second {
		d = time.Second
	}
	return d
}

// NextAfter computes the next beacon time. ok=false means the agent must
// stop: the kill date has passed.
func (p Policy) NextAfter(now time.Time, failures int) (time.Time, bool) {
	if p.KillPassed(now) {
		return time.Time{}, false
	}
	next := now.Add(p.Delay(failures, rand.Float64()))
	if !p.InWorkHours(next) {
		start := p.nextWorkStart(next)
		// Small extra jitter so every agent in an estate does not wake at
		// exactly 09:00:00 and produce a visible cliff of DNS traffic.
		spread := time.Duration(rand.Int63n(int64(p.Sleep/2) + 1))
		next = start.Add(spread)
	}
	return next, true
}

func PolicyFrom(cfg protocol.AgentConfig) (Policy, error) {
	if err := cfg.Validate(); err != nil {
		return Policy{}, err
	}
	p := Policy{
		Sleep:      time.Duration(cfg.SleepMS) * time.Millisecond,
		Jitter:     float64(cfg.JitterPct) / 100,
		WorkStart:  cfg.WorkStart,
		WorkEnd:    cfg.WorkEnd,
		BackoffMax: time.Duration(cfg.BackoffMaxMS) * time.Millisecond,
		Padding: protocol.Padding{
			Bucket: 96,
			Min:    cfg.PaddingMin,
			Max:    cfg.PaddingMax,
		},
	}
	if p.BackoffMax <= 0 {
		p.BackoffMax = 30 * time.Minute
	}
	if cfg.KillDate != "" {
		t, err := time.ParseInLocation("2006-01-02", cfg.KillDate, time.Local)
		if err != nil {
			return Policy{}, fmt.Errorf("agent: kill date: %w", err)
		}
		// The kill date is inclusive: stop at the end of that day.
		p.KillDate = t.Add(24 * time.Hour)
	}
	return p, nil
}
