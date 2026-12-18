package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// A deliberately small DNS codec (RFC 1035 subset + EDNS0). It exists so
// that both the listener and the agent share one tested implementation
// instead of hand-rolling packet surgery in two places.
//
// Supported: one question, name compression on read, TXT answers, OPT
// (EDNS0) for payload-size negotiation. Everything else is skipped
// generically, which is what a tunnel endpoint needs.

const (
	TypeA    uint16 = 1
	TypeTXT  uint16 = 16
	TypeOPT  uint16 = 41
	ClassIN  uint16 = 1
	DefaultUDPSize = 512
)

var errMalformed = errors.New("dns: malformed message")

type Query struct {
	ID      uint16
	Name    string
	Type    uint16
	UDPSize uint16 // 0 when the client did not send EDNS0
}

type Response struct {
	ID     uint16
	TC     bool
	RCode  uint8
	TXT    [][]byte // concatenated strings of every TXT record, in order
	Record int
}

func encodeName(name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return []byte{0}, nil
	}
	if len(name) > MaxQNameLen {
		return nil, fmt.Errorf("dns: name too long (%d)", len(name))
	}
	var out []byte
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > MaxLabelLen {
			return nil, fmt.Errorf("dns: bad label %q", label)
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0), nil
}

// readName decodes a (possibly compressed) name and returns the offset just
// past the name in the original buffer.
func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	pos := off
	next := -1
	for hops := 0; hops < 32; hops++ {
		if pos >= len(msg) {
			return "", 0, errMalformed
		}
		l := int(msg[pos])
		switch {
		case l == 0:
			pos++
			if next < 0 {
				next = pos
			}
			return strings.Join(labels, "."), next, nil
		case l&0xC0 == 0xC0:
			if pos+1 >= len(msg) {
				return "", 0, errMalformed
			}
			ptr := int(msg[pos]&0x3F)<<8 | int(msg[pos+1])
			if next < 0 {
				next = pos + 2
			}
			if ptr >= len(msg) {
				return "", 0, errMalformed
			}
			pos = ptr
		case l > MaxLabelLen || pos+1+l > len(msg):
			return "", 0, errMalformed
		default:
			labels = append(labels, string(msg[pos+1:pos+1+l]))
			pos += 1 + l
		}
	}
	return "", 0, errMalformed
}

// skipRR advances past one resource record and reports its type.
func skipRR(msg []byte, off int) (int, uint16, uint16, error) {
	_, off, err := readName(msg, off)
	if err != nil {
		return 0, 0, 0, err
	}
	if off+10 > len(msg) {
		return 0, 0, 0, errMalformed
	}
	typ := binary.BigEndian.Uint16(msg[off:])
	class := binary.BigEndian.Uint16(msg[off+2:])
	rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
	off += 10
	if off+rdlen > len(msg) {
		return 0, 0, 0, errMalformed
	}
	return off + rdlen, typ, class, nil
}

func BuildQuery(id uint16, name string, qtype, udpSize uint16) ([]byte, error) {
	qn, err := encodeName(name)
	if err != nil {
		return nil, err
	}
	msg := make([]byte, 12, 12+len(qn)+4+11)
	binary.BigEndian.PutUint16(msg[0:], id)
	binary.BigEndian.PutUint16(msg[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(msg[4:], 1)      // QDCOUNT
	if udpSize > 0 {
		binary.BigEndian.PutUint16(msg[10:], 1) // ARCOUNT
	}
	msg = append(msg, qn...)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:], qtype)
	binary.BigEndian.PutUint16(tail[2:], ClassIN)
	msg = append(msg, tail[:]...)
	if udpSize > 0 {
		opt := []byte{0, 0, 41, 0, 0, 0, 0, 0, 0, 0, 0} // root, OPT, class=size below
		binary.BigEndian.PutUint16(opt[3:], udpSize)
		msg = append(msg, opt...)
	}
	return msg, nil
}

func ParseQuery(msg []byte) (*Query, error) {
	if len(msg) < 12 {
		return nil, errMalformed
	}
	q := &Query{ID: binary.BigEndian.Uint16(msg[0:])}
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	ns := int(binary.BigEndian.Uint16(msg[8:]))
	ar := int(binary.BigEndian.Uint16(msg[10:]))
	if qd != 1 {
		return nil, fmt.Errorf("dns: qdcount=%d", qd)
	}
	name, off, err := readName(msg, 12)
	if err != nil {
		return nil, err
	}
	if off+4 > len(msg) {
		return nil, errMalformed
	}
	q.Name = name
	q.Type = binary.BigEndian.Uint16(msg[off:])
	off += 4
	for i := 0; i < an+ns; i++ {
		if off, _, _, err = skipRR(msg, off); err != nil {
			return nil, err
		}
	}
	for i := 0; i < ar; i++ {
		var typ, class uint16
		if off, typ, class, err = skipRR(msg, off); err != nil {
			return nil, err
		}
		if typ == TypeOPT {
			q.UDPSize = class
		}
	}
	return q, nil
}

// BuildResponse wraps a payload into a TXT answer. It respects the client's
// advertised UDP size (512 without EDNS0) and sets TC instead of silently
// fragmenting when the answer does not fit.
func BuildResponse(q *Query, payload []byte, serverUDPSize uint16) ([]byte, error) {
	if serverUDPSize == 0 {
		serverUDPSize = 1232
	}
	limit := int(q.UDPSize)
	if limit == 0 {
		limit = DefaultUDPSize
	}
	if limit > int(serverUDPSize) {
		limit = int(serverUDPSize)
	}

	build := func(withAnswer bool) ([]byte, error) {
		qn, err := encodeName(q.Name)
		if err != nil {
			return nil, err
		}
		msg := make([]byte, 12, 512)
		binary.BigEndian.PutUint16(msg[0:], q.ID)
		flags := uint16(0x8180) // QR|RD|RA, NOERROR
		if !withAnswer && len(payload) > 0 {
			flags |= 0x0200 // TC
		}
		binary.BigEndian.PutUint16(msg[2:], flags)
		binary.BigEndian.PutUint16(msg[4:], 1)
		if withAnswer {
			binary.BigEndian.PutUint16(msg[6:], 1)
		}
		binary.BigEndian.PutUint16(msg[10:], 1) // OPT
		msg = append(msg, qn...)
		var tail [4]byte
		binary.BigEndian.PutUint16(tail[0:], TypeTXT)
		binary.BigEndian.PutUint16(tail[2:], ClassIN)
		msg = append(msg, tail[:]...)
		if withAnswer {
			var fixed [12]byte
			binary.BigEndian.PutUint16(fixed[0:], 0xC00C) // pointer to question name
			binary.BigEndian.PutUint16(fixed[2:], TypeTXT)
			binary.BigEndian.PutUint16(fixed[4:], ClassIN)
			binary.BigEndian.PutUint32(fixed[6:], 0) // TTL 0: nothing may cache our frames
			var rdata []byte
			for _, s := range PackTXT(payload) {
				rdata = append(rdata, byte(len(s)))
				rdata = append(rdata, s...)
			}
			binary.BigEndian.PutUint16(fixed[10:], uint16(len(rdata)))
			msg = append(msg, fixed[:]...)
			msg = append(msg, rdata...)
		}
		opt := []byte{0, 0, 41, 0, 0, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint16(opt[3:], serverUDPSize)
		msg = append(msg, opt...)
		return msg, nil
	}

	full, err := build(true)
	if err != nil {
		return nil, err
	}
	if len(full) <= limit {
		return full, nil
	}
	return build(false)
}

func ParseResponse(msg []byte) (*Response, error) {
	if len(msg) < 12 {
		return nil, errMalformed
	}
	r := &Response{ID: binary.BigEndian.Uint16(msg[0:])}
	flags := binary.BigEndian.Uint16(msg[2:])
	r.TC = flags&0x0200 != 0
	r.RCode = uint8(flags & 0x000F)
	if flags&0x8000 == 0 {
		return nil, fmt.Errorf("dns: not a response")
	}
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	var err error
	for i := 0; i < qd; i++ {
		if _, off, err = readName(msg, off); err != nil {
			return nil, err
		}
		off += 4
		if off > len(msg) {
			return nil, errMalformed
		}
	}
	for i := 0; i < an; i++ {
		var typ uint16
		var start = off
		if off, typ, _, err = skipRR(msg, off); err != nil {
			return nil, err
		}
		if typ != TypeTXT {
			continue
		}
		// Re-walk the record to reach its RDATA.
		_, p, err := readName(msg, start)
		if err != nil || p+10 > len(msg) {
			return nil, errMalformed
		}
		rdlen := int(binary.BigEndian.Uint16(msg[p+8:]))
		rd := msg[p+10 : p+10+rdlen]
		for len(rd) > 0 {
			l := int(rd[0])
			if 1+l > len(rd) {
				break
			}
			r.TXT = append(r.TXT, rd[1:1+l])
			rd = rd[1+l:]
		}
		r.Record++
	}
	return r, nil
}
