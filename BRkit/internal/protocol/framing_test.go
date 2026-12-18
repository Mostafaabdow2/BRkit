package protocol

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"
)

func TestFramingRoundTrip(t *testing.T) {
	domain := "brkit.lab"
	payload := make([]byte, 401)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	per := MaxDataPerQuery(domain)
	if per <= 0 {
		t.Fatalf("bad budget %d", per)
	}
	chunks := SplitPayload(payload, per)
	if len(chunks) < 2 {
		t.Fatalf("expected several chunks, got %d", len(chunks))
	}
	asm := NewAssembler(time.Minute, 1<<20)
	var got []byte
	for i, c := range chunks {
		qname, err := BuildQName(ChunkHeader{Version: Version, MsgID: 0x1234, Index: uint8(i), Total: uint8(len(chunks))}, c, domain)
		if err != nil {
			t.Fatalf("chunk %d: %v", i, err)
		}
		raw, err := BuildQuery(1, qname, TypeTXT, 1232)
		if err != nil {
			t.Fatal(err)
		}
		q, err := ParseQuery(raw)
		if err != nil {
			t.Fatalf("parse query: %v", err)
		}
		labels, ok := SplitQName(q.Name, domain)
		if !ok {
			t.Fatalf("split qname %q", q.Name)
		}
		ch, err := ParseChunkHeader(labels[0])
		if err != nil {
			t.Fatalf("chunk header: %v", err)
		}
		data, err := DataFromLabels(labels[1:])
		if err != nil {
			t.Fatalf("data labels: %v", err)
		}
		full, done, err := asm.Add("peer", ch, data, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if done {
			got = full
		}
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("roundtrip mismatch: got %d bytes, want %d", len(got), len(payload))
	}
}

func TestQNameLimits(t *testing.T) {
	domain := "brkit.lab"
	per := MaxDataPerQuery(domain)
	data := make([]byte, per)
	qname, err := BuildQName(ChunkHeader{Version: Version, MsgID: 1, Index: 0, Total: 1}, data, domain)
	if err != nil {
		t.Fatal(err)
	}
	if len(qname) > MaxQNameLen {
		t.Fatalf("qname %d bytes", len(qname))
	}
	if _, err := BuildQName(ChunkHeader{Version: Version, MsgID: 1, Index: 0, Total: 1}, make([]byte, per+1), domain); err == nil {
		t.Fatal("expected overflow error")
	}
}

func TestTXT(t *testing.T) {
	payload := make([]byte, 500)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	back, err := UnpackTXT(PackTXT(payload))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, payload) {
		t.Fatalf("txt roundtrip: got %d want %d", len(back), len(payload))
	}
}

func TestWindow(t *testing.T) {
	var w Window
	if w.Accept(0) {
		t.Fatal("seq 0 must be rejected")
	}
	for _, s := range []uint64{1, 2, 3, 5, 4} {
		if !w.Accept(s) {
			t.Fatalf("seq %d should be accepted", s)
		}
	}
	if w.Accept(3) {
		t.Fatal("replay of 3 must be rejected")
	}
	if !w.Accept(100) {
		t.Fatal("jump forward must be accepted")
	}
	if w.Accept(10) {
		t.Fatal("old seq outside window must be rejected")
	}
	if !w.Accept(99) || !w.Accept(98) {
		t.Fatal("recent seq inside window must be accepted once")
	}
	if w.Accept(99) {
		t.Fatal("duplicate inside window must be rejected")
	}
}
