package protocol

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// DNS framing.
//
// A DNS query name is the cheapest anonymously-usable transport on almost
// any network: UDP/53 is allowed out of most egress filters because blocking
// it breaks name resolution outright. BRkit therefore treats the qname as a
// byte pipe:
//
//	qname = <ctl-label>.<data-label>...<data-label>.<domain>
//
// ctl-label is 5 bytes (1 version, 2 message id, 1 chunk index, 1 chunk
// total) encoded with base32, which lands on exactly 8 characters. Data
// labels carry 38 raw bytes each (61 base32 chars) because a DNS label is
// limited to 63 characters and base32 expands 5 bytes into 8 characters.
//
// base32hex vs base32: standard base32 (A-Z2-7) lower-cased survives the
// case-insensitive comparisons some resolvers apply, and avoids the
// digits 0/1/8/9 that would look unusual in a hostname.
const (
	CtlLabelLen  = 8
	BytesPerData = 38
	MaxLabelLen  = 63
	MaxQNameLen  = 253
	MaxChunks    = 64
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func B32Encode(b []byte) string { return strings.ToLower(b32.EncodeToString(b)) }

func B32Decode(s string) ([]byte, error) {
	return b32.DecodeString(strings.ToUpper(s))
}

// ChunkHeader rides in the first label of every query.
type ChunkHeader struct {
	Version uint8
	MsgID   uint16
	Index   uint8
	Total   uint8
}

var ErrBadChunk = errors.New("framing: bad chunk header")

func (c ChunkHeader) Encode() string {
	var b [5]byte
	b[0] = c.Version
	binary.BigEndian.PutUint16(b[1:], c.MsgID)
	b[3] = c.Index
	b[4] = c.Total
	return B32Encode(b[:])
}

func ParseChunkHeader(label string) (ChunkHeader, error) {
	raw, err := B32Decode(label)
	if err != nil || len(raw) != 5 {
		return ChunkHeader{}, ErrBadChunk
	}
	c := ChunkHeader{
		Version: raw[0],
		MsgID:   binary.BigEndian.Uint16(raw[1:]),
		Index:   raw[3],
		Total:   raw[4],
	}
	if c.Version != Version {
		return ChunkHeader{}, fmt.Errorf("%w: version %d", ErrBadChunk, c.Version)
	}
	if c.Total == 0 || c.Index >= c.Total {
		return ChunkHeader{}, fmt.Errorf("%w: index %d/%d", ErrBadChunk, c.Index, c.Total)
	}
	return c, nil
}

// MaxDataPerQuery computes how many payload bytes fit in one qname for a
// given domain suffix. It is a budget calculation, not a guess: the suffix,
// the control label and the dots are subtracted from the 253-byte name
// limit, then the remainder is divided by one data label plus its dot.
func MaxDataPerQuery(domain string) int {
	reserved := len(domain) + 1 + CtlLabelLen + 1
	budget := MaxQNameLen - reserved
	labels := budget / (BytesPerData*8/5 + 1) // 61 chars + dot
	if labels < 1 {
		labels = 1
	}
	if labels > 4 {
		labels = 4 // keep individual datagrams small; latency is the enemy of stealth
	}
	return labels * BytesPerData
}

// BuildQName assembles one query name carrying a chunk.
func BuildQName(ch ChunkHeader, data []byte, domain string) (string, error) {
	if len(data) > MaxDataPerQuery(domain) {
		return "", fmt.Errorf("framing: %d bytes does not fit one query", len(data))
	}
	labels := []string{ch.Encode()}
	for off := 0; off < len(data); off += BytesPerData {
		end := off + BytesPerData
		if end > len(data) {
			end = len(data)
		}
		labels = append(labels, B32Encode(data[off:end]))
	}
	name := strings.Join(labels, ".") + "." + domain
	if len(name) > MaxQNameLen {
		return "", fmt.Errorf("framing: qname %d bytes exceeds limit", len(name))
	}
	return name, nil
}

// SplitQName strips the domain suffix and returns the labels that belong to
// the tunnel. It rejects names outside the configured domain so the listener
// can never be pointed at a third party.
func SplitQName(name, domain string) ([]string, bool) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	if name == domain {
		return nil, false
	}
	suffix := "." + domain
	if !strings.HasSuffix(name, suffix) {
		return nil, false
	}
	labels := strings.Split(strings.TrimSuffix(name, suffix), ".")
	if len(labels) < 2 {
		return nil, false
	}
	return labels, true
}

// DataFromLabels decodes the data labels of one query.
func DataFromLabels(labels []string) ([]byte, error) {
	var out []byte
	for _, l := range labels {
		if len(l) > MaxLabelLen {
			return nil, fmt.Errorf("framing: label %d bytes", len(l))
		}
		b, err := B32Decode(l)
		if err != nil {
			return nil, fmt.Errorf("framing: label decode: %w", err)
		}
		out = append(out, b...)
	}
	return out, nil
}

// SplitPayload chops a logical message into query-sized chunks.
func SplitPayload(payload []byte, perChunk int) [][]byte {
	if perChunk <= 0 {
		perChunk = BytesPerData
	}
	if len(payload) == 0 {
		return [][]byte{{}}
	}
	var out [][]byte
	for off := 0; off < len(payload); off += perChunk {
		end := off + perChunk
		if end > len(payload) {
			end = len(payload)
		}
		out = append(out, payload[off:end])
	}
	if len(out) > MaxChunks {
		return nil
	}
	return out
}

// NewMsgID returns a random 16-bit id used to correlate chunks of the same
// logical message. 16 bits is enough because an assembly lives for seconds,
// not minutes.
func NewMsgID() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 1
	}
	return binary.BigEndian.Uint16(b[:])
}

// Assembler reassembles chunked messages per peer. Entries expire so a
// half-delivered message can never pin memory.
type Assembler struct {
	mu      sync.Mutex
	entries map[string]*assembly
	ttl     time.Duration
	maxSize int
}

type assembly struct {
	total   uint8
	parts   [][]byte
	have    int
	size    int
	updated time.Time
}

func NewAssembler(ttl time.Duration, maxSize int) *Assembler {
	if ttl <= 0 {
		ttl = 45 * time.Second
	}
	if maxSize <= 0 {
		maxSize = 64 * 1024
	}
	return &Assembler{entries: map[string]*assembly{}, ttl: ttl, maxSize: maxSize}
}

var (
	ErrChunkConflict = errors.New("framing: chunk conflict")
	ErrAssemblyLarge = errors.New("framing: assembly too large")
)

// Add feeds one chunk and returns the completed message when the last piece
// arrives. key should be stable for one logical exchange (peer + msg id).
func (a *Assembler) Add(key string, h ChunkHeader, data []byte, now time.Time) ([]byte, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	e := a.entries[key]
	if e == nil {
		e = &assembly{total: h.Total, parts: make([][]byte, h.Total), updated: now}
		a.entries[key] = e
	}
	if e.total != h.Total {
		delete(a.entries, key)
		return nil, false, ErrChunkConflict
	}
	if e.parts[h.Index] == nil {
		e.parts[h.Index] = data
		e.have++
		e.size += len(data)
		e.updated = now
	}
	if e.size > a.maxSize {
		delete(a.entries, key)
		return nil, false, ErrAssemblyLarge
	}
	if e.have < int(e.total) {
		return nil, false, nil
	}
	var out []byte
	for _, p := range e.parts {
		out = append(out, p...)
	}
	delete(a.entries, key)
	return out, true, nil
}

func (a *Assembler) Sweep(now time.Time) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for k, e := range a.entries {
		if now.Sub(e.updated) > a.ttl {
			delete(a.entries, k)
			n++
		}
	}
	return n
}

func (a *Assembler) Len() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.entries)
}

// PackTXT converts an envelope into the string sequence of a TXT record.
// Each string is at most 255 bytes; concatenating them in order yields the
// original payload.
func PackTXT(payload []byte) [][]byte {
	enc := []byte(B32Encode(payload))
	var out [][]byte
	for off := 0; off < len(enc); off += 255 {
		end := off + 255
		if end > len(enc) {
			end = len(enc)
		}
		out = append(out, enc[off:end])
	}
	return out
}

// UnpackTXT reverses PackTXT.
func UnpackTXT(strs [][]byte) ([]byte, error) {
	var joined []byte
	for _, s := range strs {
		joined = append(joined, s...)
	}
	if len(joined) == 0 {
		return nil, nil
	}
	return B32Decode(string(joined))
}
