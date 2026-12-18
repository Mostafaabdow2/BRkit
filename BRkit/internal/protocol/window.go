package protocol

import "errors"

// Window is a 64-bit sliding replay window, the same idea as the anti-replay
// algorithm in IPsec (RFC 4303) and TLS record sequence tracking.
//
// Rules:
//   - seq 0 is reserved for handshake material and never accepted.
//   - a sequence number far below the highest seen (>= 64 behind) is dropped;
//     an attacker cannot rewind the window to replay old traffic.
//   - a sequence number already inside the window and already seen is
//     dropped; this catches duplicates and reorders of recent frames.
//
// The receiver must call Accept only AFTER the AEAD tag verified, otherwise
// an unauthenticated packet could advance the window and cause a denial of
// service against legitimate traffic. Authenticate, then accept.
type Window struct {
	initialized bool
	max         uint64
	bits        uint64
}

var ErrReplay = errors.New("session: replay detected")

func (w *Window) Accept(seq uint64) bool {
	if seq == 0 {
		return false
	}
	if !w.initialized {
		w.initialized = true
		w.max = seq
		w.bits = 1
		return true
	}
	if seq > w.max {
		shift := seq - w.max
		if shift >= 64 {
			w.bits = 1
		} else {
			w.bits = (w.bits << shift) | 1
		}
		w.max = seq
		return true
	}
	diff := w.max - seq
	if diff >= 64 {
		return false
	}
	mask := uint64(1) << diff
	if w.bits&mask != 0 {
		return false
	}
	w.bits |= mask
	return true
}

func (w *Window) Highest() uint64 { return w.max }
