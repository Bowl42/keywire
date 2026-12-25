package statewire

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
	"slices"
	"unicode/utf8"

	"github.com/openvandra/keywire/go/internal/statepb"
)

// Body field numbers of the requests a responder reads up to their payload
// before reading the payload itself (spec/state.md, 5.1).
const (
	BodyCommand     = 6
	BodyQuery       = 7
	BodyOpenChannel = 10
	BodyTrace       = 36
)

// headRoom bounds a head beside its name: the version, the body's tag and
// length, a command id and the tags and lengths of the name and payload,
// each varint at most 10 bytes.
const headRoom = 96

// MaxTraceEnvelope bounds a trace Envelope before its body is read.
const MaxTraceEnvelope = 578

// MaxTrailer bounds a request's trailer: the fields of its body it does
// not declare, after its payload (spec/state.md, 5.1).
const MaxTrailer = 1024

// VersionMode states whether the request head must carry a version.
type VersionMode uint8

const (
	VersionRequired VersionMode = iota
	VersionForbidden
)

// Head is an opener's trace or request read up to the payload of a command,
// query or channel open (ReadHead): the request's form and declared length
// are known, and none of the payload is read or allocated yet.
type Head struct {
	r *Reader
	n int
	b []byte // the bytes read
	// Version is the Envelope's version: 0 if it carries none. In
	// VersionRequired mode, a missing or unsupported version holds nothing more.
	Version uint32
	// Body is the body's field number in Envelope.
	Body int
	// Name and ID are a command's, query's or channel open's name and a
	// command's id; empty if absent.
	Name string
	ID   []byte
	// Payload is the declared length of a command's or channel open's
	// payload or a query's args: 0 if absent.
	Payload int
	// Trailer is the length of what follows the payload, or the fields
	// before it when it is absent: fields the body does not declare.
	Trailer int
	// env is the whole message, read already, of a request with no payload
	// left to read.
	env  *statepb.Envelope
	read bool
}

// Deferred reports whether the head's payload is still to read: a
// command, query or channel open.
func (h *Head) Deferred() bool { return h.env == nil }

// ReadHead reads an opener's trace or request as far as its form
// is known: for a command, query or channel open, the version, the body's
// tag and length, the fields before the payload and the payload's tag and
// length, in order, in at most 96 + maxName bytes; for any other request,
// all of it (a trace is bounded separately by MaxTraceEnvelope). mode
// requires the version on the first Envelope and forbids
// it on the request following a trace. The rest of a deferred head is read by Rest. Fields come in
// ascending order and in their one form, as Decode takes them; a name
// past maxName bytes or not UTF-8, or a command id of another size than
// 16, is malformed.
func (r *Reader) ReadHead(maxName int, mode VersionMode) (*Head, error) {
	var header [4]byte
	if n, err := io.ReadFull(r.r, header[:]); err != nil {
		if n > 0 && errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	n := binary.BigEndian.Uint32(header[:])
	if uint64(n) > uint64(r.bound) {
		return nil, ErrFrame
	}
	p := &headParser{r: r, n: int(n), most: headRoom + maxName, b: make([]byte, 0, 64)}
	h, err := p.parse(maxName, mode)
	if err != nil {
		return nil, err
	}
	h.b = p.b
	return h, nil
}

// Rest reads the rest of a deferred head's message, its payload exactly,
// and decodes the whole message as Decode does; a head read whole returns
// its message. A deferred head is read once: a second call fails.
func (h *Head) Rest() (*statepb.Envelope, error) {
	if h.env != nil || h.read {
		if h.env == nil {
			return nil, ErrMalformed
		}
		return h.env, nil
	}
	h.read = true
	return h.r.rest(h.n, h.b)
}

// rest reads the n-byte message whose first bytes head are, and decodes
// it.
func (r *Reader) rest(n int, head []byte) (*statepb.Envelope, error) {
	if cap(r.buf) < n {
		r.buf = make([]byte, n)
	}
	b := r.buf[:n]
	copy(b, head)
	if _, err := io.ReadFull(r.r, b[len(head):]); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return r.dec.Decode(b)
}

// headParser reads a message's first fields one by one, keeping their
// bytes.
type headParser struct {
	r    *Reader
	n    int // the message's length
	most int // the bytes a deferred head may take
	b    []byte
}

func (p *headParser) left() int { return p.n - len(p.b) }

// take reads k more bytes of the message.
func (p *headParser) take(k int) ([]byte, error) {
	if k > p.left() {
		return nil, ErrMalformed
	}
	at := len(p.b)
	p.b = slices.Grow(p.b, k)[:at+k]
	if _, err := io.ReadFull(p.r.r, p.b[at:]); err != nil {
		p.b = p.b[:at]
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return p.b[at:], nil
}

// varint reads a shortest-form varint.
func (p *headParser) varint() (uint64, error) {
	var v uint64
	for i := 0; i < 10; i++ {
		b, err := p.take(1)
		if err != nil {
			return 0, err
		}
		c := b[0]
		if i == 9 && c > 1 || i > 0 && c == 0 {
			return 0, ErrMalformed
		}
		v |= uint64(c&0x7f) << (7 * i)
		if c < 0x80 {
			return v, nil
		}
	}
	return 0, ErrMalformed
}

// tag reads a field's tag: its number and wire type.
func (p *headParser) tag() (int, int, error) {
	t, err := p.varint()
	if err != nil {
		return 0, 0, err
	}
	if t>>3 == 0 || t>>3 > 1<<29-1 {
		return 0, 0, ErrMalformed
	}
	return int(t >> 3), int(t & 7), nil
}

// length reads a length-delimited field's length: 1 to what is left, as
// a field is never at its default.
func (p *headParser) length() (int, error) {
	l, err := p.varint()
	if err != nil {
		return 0, err
	}
	if l == 0 || l > uint64(p.left()) {
		return 0, ErrMalformed
	}
	return int(l), nil
}

// skip reads the value of a field the message does not declare, of wire
// type wire, checking it is well formed.
func (p *headParser) skip(wire int) error {
	var err error
	switch wire {
	case 0:
		_, err = p.varint()
	case 1:
		_, err = p.take(8)
	case 5:
		_, err = p.take(4)
	case 2:
		var l uint64
		if l, err = p.varint(); err == nil {
			if l > uint64(p.left()) {
				return ErrMalformed
			}
			_, err = p.take(int(l))
		}
	default:
		return ErrMalformed
	}
	return err
}

func (p *headParser) parse(maxName int, mode VersionMode) (*Head, error) {
	h := &Head{r: p.r, n: p.n}
	if p.n == 0 {
		return nil, ErrMalformed
	}
	num, wire, err := p.tag()
	if err != nil {
		return nil, err
	}
	if num == 1 {
		if mode == VersionForbidden {
			return nil, ErrMalformed
		}
		v, err := p.varint()
		if err != nil {
			return nil, err
		}
		if wire != 0 || v == 0 || v > math.MaxUint32 {
			return nil, ErrMalformed
		}
		h.Version = uint32(v)
		if h.Version != Version {
			return h, nil
		}
		if p.left() == 0 {
			return nil, ErrMalformed
		}
		if num, wire, err = p.tag(); err != nil {
			return nil, err
		}
	}
	if h.Version == 0 && mode == VersionRequired {
		return h, nil
	}
	h.Body = num
	var fields []int // the body's fields before its payload, then the payload's
	switch num {
	case BodyTrace:
		if p.n > MaxTraceEnvelope {
			return nil, ErrFrame
		}
		if mode == VersionForbidden || wire != 2 {
			return nil, ErrMalformed
		}
		if err := p.trace(); err != nil {
			return nil, err
		}
		env, err := p.r.dec.Decode(p.b)
		h.env = env
		return h, err
	case BodyCommand:
		fields = []int{1, 2, 3}
	case BodyQuery, BodyOpenChannel:
		fields = []int{1, 2}
	default:
		// Any other request is read whole, as Read reads it.
		env, err := p.r.rest(p.n, p.b)
		if err != nil {
			return nil, err
		}
		h.env = env
		return h, nil
	}
	if wire != 2 {
		return nil, ErrMalformed
	}
	// The body is the Envelope's last field and the payload the body's:
	// each ends where the message does.
	// A body may be empty, as a message field may.
	body, err := p.varint()
	if err != nil {
		return nil, err
	}
	if body != uint64(p.left()) {
		return nil, ErrMalformed
	}
	payload, nameField := fields[len(fields)-1], fields[len(fields)-2]
	previous := 0
	for p.left() > 0 {
		at := p.left()
		num, wire, err := p.tag()
		if err != nil {
			return nil, err
		}
		if num > payload {
			// The payload is absent, and the trailer starts here.
			h.Trailer = at
			break
		}
		if wire != 2 || num <= previous {
			return nil, ErrMalformed
		}
		previous = num
		l, err := p.length()
		if err != nil {
			return nil, err
		}
		if num == payload {
			h.Payload, h.Trailer = l, p.left()-l
			break
		}
		switch {
		case num == nameField && l <= maxName:
			b, err := p.take(l)
			if err != nil {
				return nil, err
			}
			if !utf8.Valid(b) {
				return nil, ErrMalformed
			}
			h.Name = string(b)
		case num != nameField && l == 16:
			b, err := p.take(l)
			if err != nil {
				return nil, err
			}
			h.ID = b
		default:
			return nil, ErrMalformed
		}
		if len(p.b) > p.most {
			return nil, ErrMalformed
		}
	}
	if len(p.b) > p.most || h.Trailer > MaxTrailer {
		return nil, ErrMalformed
	}
	return h, nil
}

// trace checks each nested length before copying its bounded string. The
// outer frame bound was checked as soon as its body tag was known.
func (p *headParser) trace() error {
	body, err := p.varint()
	if err != nil {
		return err
	}
	if body != uint64(p.left()) {
		return ErrMalformed
	}
	previous := 0
	for p.left() > 0 {
		num, wire, err := p.tag()
		if err != nil {
			return err
		}
		if num < previous || num == previous && num <= 2 {
			return ErrMalformed
		}
		previous = num
		if num > 2 {
			// A field TraceContext does not declare, within the bound.
			if err := p.skip(wire); err != nil {
				return err
			}
			continue
		}
		if wire != 2 {
			return ErrMalformed
		}
		n, err := p.length()
		if err != nil {
			return err
		}
		limit := 55
		if num == 2 {
			limit = 512
		}
		if n > limit {
			return ErrMalformed
		}
		if _, err := p.take(n); err != nil {
			return err
		}
	}
	return nil
}
