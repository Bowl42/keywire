package mux

import (
	"encoding/binary"
	"errors"
)

// A record carries one or more frames:
//
//	type (1 byte) | stream id (uvarint) | body
//
// DATA's body is a uvarint length and the payload, WINDOW's and RESET's a
// uvarint, PING's and PONG's 8 opaque bytes; OPEN, CLOSE and GOAWAY have
// none. Stream 0 is the connection: it carries PING, PONG, GOAWAY and the
// connection WINDOW.
type frameType byte

const (
	frameData frameType = iota
	frameOpen
	frameWindow
	frameClose
	frameReset
	framePing
	framePong
	frameGoAway
)

const (
	// MaxRecord is the largest record the layer below carries (a Noise
	// message minus its tag).
	MaxRecord = 65535 - 16
	// recordOverhead is spare capacity left in each record buffer so the
	// layer below can encrypt in place.
	recordOverhead = 16
	// MaxVarint is the largest value a varint carries: 2^53-1, so that
	// every implementation holds it exactly. Its encoding takes 8 bytes.
	MaxVarint uint64 = 1<<53 - 1
	maxVarint        = 8
	// maxControl bounds an encoded control frame (WINDOW or RESET).
	maxControl = 1 + 2*maxVarint
	dataHeader = 1 + 2*maxVarint
	// quantum is the most one stream sends before others get a turn.
	quantum = 16 << 10

	// StreamWindow and ConnWindow are the unacknowledged data a sender may
	// have per stream and per connection before the receiver grants more;
	// a receiver may widen its windows up to MaxStreamWindow and
	// MaxConnWindow.
	StreamWindow    = 1 << 20
	ConnWindow      = 4 << 20
	MaxStreamWindow = 16 << 20
	MaxConnWindow   = 64 << 20
)

// Reset codes.
const (
	CodeCancel  uint64 = 0
	CodeRefused uint64 = 1
)

var errMalformed = errors.New("mux: malformed frame")

type frame struct {
	typ    frameType
	stream uint64
	data   []byte
	n      uint64
}

func appendFrame(b []byte, f frame) []byte {
	b = append(b, byte(f.typ))
	b = binary.AppendUvarint(b, f.stream)
	switch f.typ {
	case frameData:
		b = binary.AppendUvarint(b, uint64(len(f.data)))
		b = append(b, f.data...)
	case framePing, framePong:
		b = append(b, f.data...)
	case frameWindow, frameReset:
		b = binary.AppendUvarint(b, f.n)
	}
	return b
}

// uvarint decodes the varint at the start of b and returns its length, or
// 0 for one that is truncated, longer than it need be, or beyond MaxVarint.
func uvarint(b []byte) (uint64, int) {
	v, k := binary.Uvarint(b)
	if k <= 0 || v > MaxVarint || k > 1 && b[k-1] == 0 {
		return 0, 0
	}
	return v, k
}

// parseFrame decodes the first frame of b and returns the rest. DATA and
// PING payloads alias b.
func parseFrame(b []byte) (frame, []byte, error) {
	if len(b) < 2 {
		return frame{}, nil, errMalformed
	}
	f := frame{typ: frameType(b[0])}
	id, k := uvarint(b[1:])
	if k == 0 {
		return frame{}, nil, errMalformed
	}
	f.stream = id
	b = b[1+k:]
	switch f.typ {
	case framePing, framePong:
		if id != 0 || len(b) < 8 {
			return frame{}, nil, errMalformed
		}
		f.data, b = b[:8], b[8:]
	case frameData:
		n, k := uvarint(b)
		if id == 0 || k == 0 || n > uint64(len(b)-k) {
			return frame{}, nil, errMalformed
		}
		f.data, b = b[k:k+int(n)], b[k+int(n):]
	case frameWindow, frameReset:
		n, k := uvarint(b)
		// A WINDOW grants something; RESET names a stream.
		if k == 0 || f.typ == frameWindow && n == 0 || f.typ == frameReset && id == 0 {
			return frame{}, nil, errMalformed
		}
		f.n, b = n, b[k:]
	case frameOpen, frameClose:
		if id == 0 {
			return frame{}, nil, errMalformed
		}
	case frameGoAway:
		if id != 0 {
			return frame{}, nil, errMalformed
		}
	default:
		return frame{}, nil, errMalformed
	}
	return f, b, nil
}
