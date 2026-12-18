// Command probe is a conformance and hostile-input harness for the BRkit
// wire protocol.
//
// It registers like a real agent, then deliberately misbehaves: replays old
// frames, sends stale timestamps, corrupts ciphertext and knocks on the door
// with the wrong key. Each attack must be rejected *and* the session must
// keep working afterwards - - that second part is what proves the replay
// window was not poisoned by unauthenticated traffic.
//
//	go run ./cmd/probe -server 127.0.0.1:5353 -domain brkit.lab
package main

import (
	"context"
	"io"
	"log/slog"
	"crypto/sha256"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"time"

	"brkit/internal/agent"
	brcrypto "brkit/internal/crypto"
	"brkit/internal/protocol"
)

type check struct {
	name string
	want string
	got  string
	pass bool
}

type probe struct {
	tr  *agent.Transport
	cl  *agent.Client
	tag uint32
	tx  *brcrypto.Suite
	rx  *brcrypto.Suite
	out []check
}

func main() {
	server := flag.String("server", "127.0.0.1:5353", "server UDP address")
	domain := flag.String("domain", "brkit.lab", "tunnel domain")
	pskB64 := flag.String("psk", "", "base64 PSK (empty = demo key)")
	flag.Parse()

	psk, err := loadPSK(*pskB64)
	if err != nil {
		fmt.Fprintln(os.Stderr, "psk:", err)
		os.Exit(2)
	}
	log := quietLogger()
	tr := agent.NewTransport(*server, *domain, log)
	tr.Timeout = 800 * time.Millisecond
	tr.Retries = 1

	meta := protocol.Register{
		AgentID:      "probe-" + time.Now().Format("150405"),
		Hostname:     "probe",
		Username:     "probe",
		Arch:         "probe",
		OS:           "probe",
		Capabilities: []string{protocol.CapSysinfo, protocol.CapEcho, protocol.CapNoop},
	}
	cl, err := agent.NewClient(tr, psk, meta, log)
	if err != nil {
		fmt.Fprintln(os.Stderr, "client:", err)
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	ack, err := cl.Register(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "handshake failed:", err)
		os.Exit(2)
	}
	tag, tx, rx, _ := cl.Material()
	p := &probe{tr: tr, cl: cl, tag: tag, tx: tx, rx: rx}

	fmt.Printf("BRkit protocol probe\n  agent   : %s\n  session : %s\n  tag     : %08x\n\n",
		meta.AgentID, ack.SessionID, tag)

	p.record("REGISTER handshake", "session id + policy", fmt.Sprintf("sid=%s sleep=%dms", ack.SessionID, ack.Config.SleepMS), ack.SessionID != "")

	// 1. Normal poll: the server should have seeded at least one task.
	tasks, err := p.checkin(ctx, 1, time.Now(), protocol.Checkin{})
	p.record("CHECKIN returns tasks", ">= 1 task", describe(tasks, err), err == nil && tasks != nil && len(tasks.Tasks) >= 1)

	var taskID string
	if tasks != nil && len(tasks.Tasks) > 0 {
		taskID = tasks.Tasks[0].ID
	}

	// 2. Deliver a result for it.
	res, err := p.checkin(ctx, 2, time.Now(), protocol.Checkin{
		Results: []protocol.Result{{TaskID: taskID, Status: protocol.StatusCompleted, Output: "probe-ok"}},
	})
	p.record("CHECKIN carries RESULT", "accepted, session healthy", describe(res, err), err == nil)

	// 3. Replay attack: resend a byte-identical frame.
	raw := p.build(protocol.MsgCheckin, protocol.Checkin{}, 3, time.Now())
	if _, err := p.tr.Exchange(ctx, raw); err != nil {
		p.record("replay: first delivery", "accepted", "error: "+err.Error(), false)
	} else {
		_, replayErr := p.tr.Exchange(ctx, raw)
		p.record("replay: duplicate frame", "silently dropped", errText(replayErr), replayErr != nil)
	}
	// 4. Recovery: the window must not have been poisoned.
	_, recErr := p.checkin(ctx, 4, time.Now(), protocol.Checkin{})
	p.record("recovery after replay", "session still usable", errText(recErr), recErr == nil)

	// 5. Stale timestamp (10 minutes in the past).
	_, staleErr := p.checkin(ctx, 5, time.Now().Add(-10*time.Minute), protocol.Checkin{})
	p.record("stale timestamp", "rejected", errText(staleErr), staleErr != nil)
	_, recErr = p.checkin(ctx, 6, time.Now(), protocol.Checkin{})
	p.record("recovery after stale", "session still usable", errText(recErr), recErr == nil)

	// 6. Tampered ciphertext.
	tampered := p.build(protocol.MsgCheckin, protocol.Checkin{}, 7, time.Now())
	if len(tampered) > protocol.HeaderLen+1 {
		tampered[len(tampered)-1] ^= 0xFF
	}
	_, tamperErr := p.tr.Exchange(ctx, tampered)
	p.record("tampered ciphertext", "AEAD rejects", errText(tamperErr), tamperErr != nil)
	_, recErr = p.checkin(ctx, 8, time.Now(), protocol.Checkin{})
	p.record("recovery after tamper", "session still usable", errText(recErr), recErr == nil)

	// 7. Unknown session tag.
	wrong := p.buildWithTag(p.tag+1, protocol.MsgCheckin, protocol.Checkin{}, 9, time.Now())
	_, tagErr := p.tr.Exchange(ctx, wrong)
	p.record("unknown session tag", "rejected", errText(tagErr), tagErr != nil)
	_, recErr = p.checkin(ctx, 10, time.Now(), protocol.Checkin{})
	p.record("recovery after wrong tag", "session still usable", errText(recErr), recErr == nil)

	// 8. REGISTER with a key the server does not know.
	other := sha256.Sum256([]byte("some-other-engagement"))
	badClient, _ := agent.NewClient(tr, other[:], protocol.Register{
		AgentID: "probe-intruder", Hostname: "x", Username: "x", Arch: "x", OS: "x",
		Capabilities: []string{protocol.CapNoop},
	}, log)
	_, keyErr := badClient.Register(ctx)
	p.record("REGISTER with wrong PSK", "rejected", errText(keyErr), keyErr != nil)

	p.print()
	if p.failed() > 0 {
		os.Exit(1)
	}
}

func (p *probe) checkin(ctx context.Context, seq uint64, ts time.Time, chk protocol.Checkin) (*protocol.CheckinAck, error) {
	raw := p.build(protocol.MsgCheckin, chk, seq, ts)
	respRaw, err := p.tr.Exchange(ctx, raw)
	if err != nil {
		return nil, err
	}
	resp, err := protocol.Parse(respRaw)
	if err != nil {
		return nil, err
	}
	pt, err := p.rx.Open(p.rx.SeqNonce(resp.Header.Seq), resp.Payload, resp.AAD())
	if err != nil {
		return nil, err
	}
	var ack protocol.CheckinAck
	if err := protocol.Decode(pt, &ack); err != nil {
		return nil, err
	}
	return &ack, nil
}

func (p *probe) build(mt protocol.MsgType, req any, seq uint64, ts time.Time) []byte {
	return p.buildWithTag(p.tag, mt, req, seq, ts)
}

func (p *probe) buildWithTag(tag uint32, mt protocol.MsgType, req any, seq uint64, ts time.Time) []byte {
	pt, err := protocol.Encode(req, protocol.Padding{})
	if err != nil {
		panic(err)
	}
	h := protocol.Header{
		Version:     protocol.Version,
		Type:        mt,
		SessionTag:  tag,
		Seq:         seq,
		TimestampMS: uint64(ts.UnixMilli()),
		PayloadLen:  uint16(p.tx.SealedLen(len(pt))),
	}
	ct, err := p.tx.Seal(p.tx.SeqNonce(seq), pt, h.Marshal())
	if err != nil {
		panic(err)
	}
	raw, err := (&protocol.Envelope{Header: h, Payload: ct}).Marshal()
	if err != nil {
		panic(err)
	}
	return raw
}

func (p *probe) record(name, want, got string, pass bool) {
	p.out = append(p.out, check{name: name, want: want, got: got, pass: pass})
}

func (p *probe) print() {
	fmt.Printf("%-26s %-28s %-40s %s\n", "TEST", "EXPECTED", "OBSERVED", "RESULT")
	fmt.Printf("%-26s %-28s %-40s %s\n", "----", "--------", "--------", "------")
	for _, c := range p.out {
		status := "PASS"
		if !c.pass {
			status = "FAIL"
		}
		fmt.Printf("%-26s %-28s %-40s %s\n", c.name, c.want, truncate(c.got, 40), status)
	}
	fmt.Printf("\n%d checks, %d failed\n", len(p.out), p.failed())
}

func (p *probe) failed() int {
	n := 0
	for _, c := range p.out {
		if !c.pass {
			n++
		}
	}
	return n
}

func describe(a *protocol.CheckinAck, err error) string {
	if err != nil {
		return "error: " + err.Error()
	}
	if a == nil {
		return "empty"
	}
	return fmt.Sprintf("%d task(s)", len(a.Tasks))
}

func errText(err error) string {
	if err == nil {
		return "response received"
	}
	return "dropped: " + err.Error()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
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
		return nil, fmt.Errorf("psk must decode to 32 bytes")
	}
	return key, nil
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}
