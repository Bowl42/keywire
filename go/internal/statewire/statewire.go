// Package statewire frames State's messages on a stream: a 4-byte
// big-endian length and an Envelope, at most a bound fixed before any of
// it is read, decoded in one strict form: the Envelope closed, every message
// within a body open to fields it does not declare. spec/state.md, section 5,
// specifies it.
package statewire

import (
	"encoding/binary"
	"errors"
	"io"

	"github.com/openvandra/keywire/go/internal/statepb"
	"github.com/openvandra/keywire/go/internal/strictpb"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Version is the State protocol version spoken.
const Version = 1

// Request reports whether body is a request's field number in Envelope:
// 2 to 14.
func Request(body int) bool { return body >= 2 && body <= 14 }

// Fixed protocol bounds.
const (
	MaxCode     = 64
	MaxMessage  = 256
	MaxVersions = 16
	Buckets     = 16
	// BatchEntries bounds the entries of one SyncBatch.
	BatchEntries = 60
)

var (
	// ErrFrame is a message past its bound.
	ErrFrame = errors.New("keywire: a state message past its bound")
	// ErrMalformed is a message not in the one form State takes.
	ErrMalformed = errors.New("keywire: a malformed state message")
)

// Counts bound the repeated fields a receiver takes.
type Counts struct {
	PageEntries    int
	MaxCollections int
}

// Decoder decodes Envelopes under fixed counts.
type Decoder struct {
	closed strictpb.Closed
}

// NewDecoder is a decoder taking at most c's elements of each repeated
// field.
func NewDecoder(c Counts) *Decoder {
	d := &Decoder{}
	d.closed.Most = func(fd protoreflect.FieldDescriptor) int {
		switch fd.FullName() {
		case "keywire.state.v1.Info.versions", "keywire.state.v1.Failure.supported":
			return MaxVersions
		case "keywire.state.v1.RowBatch.rows", "keywire.state.v1.LogBatch.entries", "keywire.state.v1.FeedBatch.entries":
			return c.PageEntries
		case "keywire.state.v1.CollectionDigests.buckets":
			return Buckets
		case "keywire.state.v1.SyncSummary.collections":
			return c.MaxCollections
		case "keywire.state.v1.SyncBatch.entries":
			return BatchEntries
		}
		return 0
	}
	// The Envelope is closed; every message within a body is open
	// (spec/state.md, 5.6).
	d.closed.Open = func(md protoreflect.MessageDescriptor) bool {
		return md.FullName() != "keywire.state.v1.Envelope"
	}
	return d
}

// Decode decodes b, one Envelope's bytes.
func (d *Decoder) Decode(b []byte) (*statepb.Envelope, error) {
	env := &statepb.Envelope{}
	if err := d.closed.Unmarshal(b, env); err != nil || env.Body == nil {
		return nil, ErrMalformed
	}
	return env, nil
}

// Reader reads Envelopes from a stream, each at most its bound.
type Reader struct {
	r     io.Reader
	bound int
	dec   *Decoder
	buf   []byte
}

// NewReader reads from r messages of at most bound bytes, decoded by dec.
func NewReader(r io.Reader, bound int, dec *Decoder) *Reader {
	return &Reader{r: r, bound: bound, dec: dec}
}

// Read reads the next Envelope. It returns io.EOF only at a message
// boundary, and the size of the message read.
func (r *Reader) Read() (*statepb.Envelope, int, error) {
	var header [4]byte
	if n, err := io.ReadFull(r.r, header[:]); err != nil {
		if n > 0 && errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, 0, err
	}
	n := binary.BigEndian.Uint32(header[:])
	if uint64(n) > uint64(r.bound) {
		return nil, 0, ErrFrame
	}
	if cap(r.buf) < int(n) {
		r.buf = make([]byte, n)
	}
	b := r.buf[:n]
	if _, err := io.ReadFull(r.r, b); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, 0, err
	}
	env, err := r.dec.Decode(b)
	return env, int(n), err
}

// Writer writes Envelopes to a stream, each at most its bound.
type Writer struct {
	w     io.Writer
	bound int
	buf   []byte
}

// NewWriter writes to w messages of at most bound bytes.
func NewWriter(w io.Writer, bound int) *Writer { return &Writer{w: w, bound: bound} }

// Write writes env.
func (w *Writer) Write(env *statepb.Envelope) error {
	size := proto.Size(env)
	if size > w.bound {
		return ErrFrame
	}
	b := binary.BigEndian.AppendUint32(w.buf[:0], uint32(size))
	b, err := proto.MarshalOptions{UseCachedSize: true}.MarshalAppend(b, env)
	if err != nil {
		return err
	}
	// Keep a small buffer only; a large one goes with the message.
	if cap(b) <= 64<<10 {
		w.buf = b
	}
	_, err = w.w.Write(b)
	return err
}

// Encode is env's bytes with their length, as they travel.
func Encode(env *statepb.Envelope) []byte {
	b, _ := proto.Marshal(env)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
}

// Varint is how many bytes n takes as a protobuf varint.
func Varint(n uint64) uint64 {
	l := uint64(1)
	for ; n >= 0x80; n >>= 7 {
		l++
	}
	return l
}
