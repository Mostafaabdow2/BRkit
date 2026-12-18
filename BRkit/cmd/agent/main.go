// Command agent runs the reference beacon against a BRkit server.
//
//	go run ./cmd/agent -server 127.0.0.1:5353 -domain brkit.lab -sleep 2s
package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"log/slog"
	"math/rand"
	"os"
	"os/signal"
	"os/user"
	"runtime"
	"syscall"
	"time"

	"brkit/internal/agent"
	"brkit/internal/crypto"
	"brkit/internal/protocol"
)

// buildID is stamped at link time in real deployments:
//
//	go build -ldflags "-X main.buildID=$(git rev-parse --short HEAD)"
var buildID = "dev"

func main() {
	var (
		srv      = flag.String("server", "127.0.0.1:5353", "server UDP address")
		domain   = flag.String("domain", "brkit.lab", "tunnel domain suffix")
		pskB64   = flag.String("psk", "", "base64 32-byte PSK (empty = demo key)")
		id       = flag.String("id", "", "agent id (empty = random)")
		sleep    = flag.Duration("sleep", 3*time.Second, "initial sleep between pulses")
		jitter   = flag.Int("jitter", 20, "initial jitter percent 0..90")
		hours    = flag.String("hours", "", "working hours start-end, e.g. 09:00-18:00")
		kill     = flag.String("kill", "", "kill date YYYY-MM-DD")
		maxTicks = flag.Int("max-ticks", 0, "stop after N pulses (0 = forever)")
		dropOne  = flag.Bool("drop-first", false, "drop the first dispatched task (lease-timeout demo)")
		eager    = flag.Bool("eager", false, "send results immediately after execution")
		ackEarly = flag.Bool("ack-early", false, "acknowledge tasks before executing (keeps leases alive)")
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

	psk, err := loadPSK(*pskB64)
	if err != nil {
		log.Error("psk", "err", err)
		os.Exit(1)
	}
	agentID := *id
	if agentID == "" {
		agentID = randomID()
	}

	meta := protocol.Register{
		AgentID:      agentID,
		Hostname:     hostname(),
		Username:     username(),
		Arch:         runtime.GOARCH,
		OS:           runtime.GOOS,
		PID:          os.Getpid(),
		BuildID:      buildID,
		Capabilities: append([]string(nil), protocol.AllCapabilities...),
	}

	initial := protocol.DefaultConfig()
	initial.SleepMS = sleep.Milliseconds()
	initial.JitterPct = *jitter
	initial.KillDate = *kill
	if *hours != "" {
		var a, b string
		if _, err := fmt.Sscanf(*hours, "%5s-%5s", &a, &b); err != nil {
			log.Error("hours", "err", "expected HH:MM-HH:MM")
			os.Exit(1)
		}
		initial.WorkStart, initial.WorkEnd = a, b
	}

	tr := agent.NewTransport(*srv, *domain, log)
	cl, err := agent.NewClient(tr, psk, meta, log)
	if err != nil {
		log.Error("client", "err", err)
		os.Exit(1)
	}
	exec := agent.NewExecutor(agentID, initial)

	fmt.Printf(`BRkit agent
  id      : %s
  psk id  : %04x (%s)
  server  : udp://%s  domain=%s
  caps    : %v
`, agentID, crypto.KeyID(psk), crypto.Fingerprint(psk), *srv, *domain, meta.Capabilities)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	rt := &agent.Runtime{
		Client:    cl,
		Exec:      exec,
		Log:       log,
		DropFirst: *dropOne,
		MaxTicks:  *maxTicks,
		Eager:     *eager,
		AckEarly:  *ackEarly,
	}
	if err := rt.Run(ctx); err != nil && err != context.Canceled {
		log.Error("runtime", "err", err)
		os.Exit(1)
	}
	log.Info("agent stopped", "session", cl.SessionID())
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

func randomID() string {
	var b [16]byte
	for i := range b {
		b[i] = byte(rand.Intn(256))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	s := hex.EncodeToString(b[:])
	return s[0:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:32]
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "unknown"
	}
	return h
}

func username() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "unknown"
}
