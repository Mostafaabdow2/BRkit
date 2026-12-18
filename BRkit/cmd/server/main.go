// Command server runs the BRkit DNS listener and tasking engine.
//
//	go run ./cmd/server -listen 127.0.0.1:5353 -domain brkit.lab
package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"brkit/internal/crypto"
	"brkit/internal/protocol"
	"brkit/internal/server"
	"brkit/internal/session"
	"brkit/internal/task"
)

func main() {
	var (
		listen   = flag.String("listen", "127.0.0.1:5353", "UDP address for the DNS listener")
		domain   = flag.String("domain", "brkit.lab", "tunnel domain suffix")
		pskB64   = flag.String("psk", "", "base64 32-byte engagement PSK (empty = demo key)")
		pskName  = flag.String("psk-name", "lab", "human name for the PSK")
		seed     = flag.String("tasks", "sysinfo;echo:hello from BRkit", "tasks for every new agent: cap[:args], ';' separated")
		pushCfg  = flag.String("push-config", "", "control frame on registration: k=v,k=v (sleep_ms,jitter_pct,work_start,work_end,kill_date)")
		lease    = flag.Duration("lease", 20*time.Second, "DISPATCHED lease before TIMEOUT")
		execTTL  = flag.Duration("exec", 90*time.Second, "EXECUTING deadline")
		attempts = flag.Int("attempts", 3, "max dispatch attempts")
		sleep    = flag.Duration("sleep", 60*time.Second, "baseline sleep handed to agents at registration")
		jitter   = flag.Int("jitter", 20, "baseline jitter percent handed to agents")
		verbose  = flag.Bool("v", false, "debug logging")
	)
	flag.Parse()

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.String("t", a.Value.Time().Format("15:04:05.000"))
			}
			return a
		},
	}))
	slog.SetDefault(log)

	psk, err := loadPSK(*pskB64)
	if err != nil {
		fatal(log, "psk", err)
	}
	pskID := crypto.KeyID(psk)

	opts := session.DefaultOptions()
	opts.DefaultPolicy.SleepMS = sleep.Milliseconds()
	opts.DefaultPolicy.JitterPct = *jitter
	var onSession func(*session.Session)
	cfg := server.Config{
		ListenAddr: *listen,
		Domain:     *domain,
		PSKs: []*session.PSK{{
			ID:    pskID,
			Name:  *pskName,
			Key:   psk,
			Suite: "xchacha20poly1305",
		}},
		Session: opts,
		Task:    task.Options{LeaseTTL: *lease, ExecTTL: *execTTL, MaxAttempts: *attempts},
		// Late-bound so the hook can use the server it belongs to.
		OnSession: func(s *session.Session) {
			if onSession != nil {
				onSession(s)
			}
		},
	}

	srv, err := server.New(cfg, log)
	if err != nil {
		fatal(log, "init", err)
	}

	seeds, err := parseSeeds(*seed)
	if err != nil {
		fatal(log, "tasks", err)
	}
	control, err := parseControl(*pushCfg)
	if err != nil {
		fatal(log, "push-config", err)
	}

	// Engagement policy lives here, not in the protocol: when a new agent
	// registers, seed its queue and schedule any initial control frame.
	onSession = func(sess *session.Session) {
		for _, sd := range seeds {
			if _, err := srv.Tasks.Enqueue(sess.AgentID, sd.cap, sd.args); err != nil {
				log.Warn("seed task rejected", "agent", sess.AgentID, "cap", sd.cap, "err", err)
				continue
			}
		}
		if control != nil {
			srv.QueueControl(sess.AgentID, *control)
		}
		if len(seeds) > 0 || control != nil {
			log.Info("policy applied", "agent", sess.AgentID, "seeded", len(seeds), "control", control != nil)
		}
	}

	fmt.Println(banner(*pskName, pskID, *domain, *listen))

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := srv.Run(ctx); err != nil {
		fatal(log, "run", err)
	}
	log.Info("server stopped", "stats", srv.Stats())
}

type seedTask struct {
	cap  string
	args json.RawMessage
}

func parseSeeds(spec string) ([]seedTask, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, nil
	}
	var out []seedTask
	for _, part := range strings.Split(spec, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		capName, argStr, _ := strings.Cut(part, ":")
		sd := seedTask{cap: strings.TrimSpace(capName)}
		if argStr != "" {
			argStr = strings.TrimSpace(argStr)
			if strings.HasPrefix(argStr, "{") || strings.HasPrefix(argStr, "\"") || strings.HasPrefix(argStr, "[") {
				if !json.Valid([]byte(argStr)) {
					return nil, fmt.Errorf("invalid JSON args for %q", sd.cap)
				}
				sd.args = json.RawMessage(argStr)
			} else {
				b, _ := json.Marshal(argStr)
				sd.args = b
			}
		}
		out = append(out, sd)
	}
	return out, nil
}

func parseControl(spec string) (*protocol.Control, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, nil
	}
	cfg := protocol.AgentConfig{}
	for _, kv := range strings.Split(spec, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if !ok {
			return nil, fmt.Errorf("expected k=v, got %q", kv)
		}
		switch strings.TrimSpace(k) {
		case "sleep_ms":
			var n int64
			if _, err := fmt.Sscanf(v, "%d", &n); err != nil {
				return nil, err
			}
			cfg.SleepMS = n
		case "jitter_pct":
			if _, err := fmt.Sscanf(v, "%d", &cfg.JitterPct); err != nil {
				return nil, err
			}
		case "work_start":
			cfg.WorkStart = v
		case "work_end":
			cfg.WorkEnd = v
		case "kill_date":
			cfg.KillDate = v
		default:
			return nil, fmt.Errorf("unknown key %q", k)
		}
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &protocol.Control{Op: protocol.OpSetConfig, Config: &cfg, Reason: "operator policy"}, nil
}

func loadPSK(b64 string) ([]byte, error) {
	if b64 == "" {
		sum := sha256.Sum256([]byte("brkit-demo-psk-v1"))
		return sum[:], nil
	}
	key, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("psk must decode to 32 bytes, got %d", len(key))
	}
	return key, nil
}

func banner(name string, id uint16, domain, listen string) string {
	return fmt.Sprintf(`
  ____  ____  _    _ _
 | __ )|  _ \| | _(_) |_
 |  _ \| |_) | |/ / | __|
 | |_) |  _ <|   <| | |_
 |____/|_| \_\_|\_\_|\__|   DNS tasking lab  v1

  listener : udp://%s
  domain   : %s
  psk      : %s (id %04x)
`, listen, domain, name, id)
}

func fatal(log *slog.Logger, what string, err error) {
	log.Error("fatal", "stage", what, "err", err)
	os.Exit(1)
}
