package keywire

import (
	"context"
	"errors"

	"github.com/openvandra/keywire/go/internal/compress"
	"github.com/openvandra/keywire/go/internal/mux"
)

// ErrCompression is a compressed stream's read error once the peer sent
// a block that does not decode (spec/compression.md); the stream is reset
// with code 0.
var ErrCompression = errors.New("keywire: malformed compressed data")

// ErrCompressionMemory is a compressed stream's read error once decoding
// its next block would hold more than Limits.CompressionMemory has room
// for, even with other streams' encoders given up; the stream is reset
// with code 1 (refused), and the connection carries on.
var ErrCompressionMemory = errors.New("keywire: no room within Limits.CompressionMemory to decode a compressed stream")

// CompressionMode chooses what a device compresses of what it sends
// (Config.Compression, spec/compression.md).
type CompressionMode uint8

const (
	// CompressAuto compresses what streams ask to have compressed, except
	// on a connection established as end-to-end loopback (Conn.Loopback),
	// where compressing costs more time than sending.
	CompressAuto CompressionMode = iota
	// CompressOff compresses nothing: streams this device opens are
	// uncompressed whatever they ask, and what it writes on compressed
	// streams its peers open goes plain.
	CompressOff
	// CompressForce compresses what streams ask to have compressed,
	// loopback or not.
	CompressForce
)

// compressing reports whether this side compresses what it sends on c's
// streams that ask for compression, as its mode has it.
func (c *Conn) compressing() bool {
	switch c.mode {
	case CompressOff:
		return false
	case CompressForce:
		return true
	}
	return !c.loopback
}

// StreamOption sets how a stream is opened.
type StreamOption func(*streamOptions)

type streamOptions struct {
	compress bool
}

// WithCompression asks for the stream's data to be compressed, both
// directions, each with a context of its own (spec/compression.md). Where
// the connection cannot (the peer, or this device, states no compression)
// or this device's Config.Compression has it compress nothing on the
// connection, the stream is opened uncompressed: Stream.Compressed tells.
//
// Compression leaks, through the lengths of what is sent, how well data
// compresses with what was sent before it on the stream. Do not compress a
// stream on which a secret and data an attacker chooses go the same way,
// or send the secret with SetWriteCompression(false).
func WithCompression() StreamOption {
	return func(o *streamOptions) { o.compress = true }
}

func (c *Conn) openStreamWith(ctx context.Context, service byte, opts []StreamOption) (*mux.Stream, error) {
	var o streamOptions
	for _, opt := range opts {
		opt(&o)
	}
	encoding := mux.EncodingNone
	if o.compress && c.compressing() {
		encoding = mux.EncodingDeflate
	}
	return c.sess.OpenEncodedStream(ctx, service, encoding)
}

// stream wraps st, of this connection.
func (c *Conn) stream(st *mux.Stream) *Stream {
	// The application's streams outlive a missed liveness probe.
	st.Keep()
	s := &Stream{st: st, peer: c.Peer(), conn: c}
	if st.Encoding() == mux.EncodingDeflate {
		s.rd = compress.NewBoundedReader(st, c.compression)
		s.wr = compress.NewQueue(compress.NewWriter(st, c.compression), st.CloseWrite)
		if c.observer != nil {
			s.wr.ObserveWait = st.QueueWait
		}
		// A peer's compressed stream, on a connection this side compresses
		// nothing on: what it writes goes plain.
		if !c.compressing() {
			s.plainOnly = true
			s.wr.SetCompression(false)
		}
		// However the stream ends, its encoder goes, and with it what the
		// connection's bound counts for it; so does its decoder's state
		// where it ended with an error (reset either way, the connection
		// gone), or nothing more can be read.
		st.OnEnd(func() {
			s.endWrite()
			if st.Failed() {
				s.endRead()
			} else {
				s.endReadIfDrained()
			}
		})
	}
	return s
}

// Compressed reports whether the stream is compressed, as asked with
// WithCompression on a connection that can be.
func (s *Stream) Compressed() bool { return s.wr != nil }

// SetWriteCompression turns compression of what this side writes next on
// or off, on a compressed stream; on any other it does nothing. What is
// written with it off is sent as it is and stays out of the compression
// context, so a secret written so cannot leak through what is compressed
// later. It is on from the start, unless Config.Compression has this side
// compress nothing on the connection, when it stays off.
func (s *Stream) SetWriteCompression(on bool) {
	if s.wr != nil {
		s.wr.SetCompression(on && !s.plainOnly)
	}
}

// writeCompressed writes p through the stream's queue: at once if the
// stream was quiet, else queued for its encoder, so that a burst goes in
// blocks of up to 64 KiB (spec/compression.md, Sending).
func (s *Stream) writeCompressed(p []byte) (int, error) {
	n, err := s.wr.Write(p)
	if errors.Is(err, compress.ErrWriteClosed) {
		// Closed or reset: the stream has the error to report.
		if serr := s.st.WriteErr(); serr != nil {
			return n, serr
		}
		return n, ErrWriteClosed
	}
	return n, err
}

// endReadIfDrained frees the decoder's state where no block can come any
// more; a Read in progress reaches the end itself.
func (s *Stream) endReadIfDrained() {
	if s.rmu.TryLock() {
		if s.st.Drained() {
			s.rd.EndIfIdle()
		}
		s.rmu.Unlock()
	}
}

func (s *Stream) readCompressed(p []byte) (int, error) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	n, err := s.rd.Read(p)
	if n > 0 && s.st.Drained() {
		// The last block: nothing more can come, nor need the context.
		s.rd.EndIfIdle()
	}
	if errors.Is(err, compress.ErrClosed) {
		// Closed or reset: the stream has the error to report.
		return s.st.Read(p)
	}
	if errors.Is(err, compress.ErrCorrupt) {
		s.st.Reset(CodeCancel)
		return n, ErrCompression
	}
	if errors.Is(err, compress.ErrMemory) {
		s.st.Reset(mux.CodeRefused)
		return n, ErrCompressionMemory
	}
	return n, err
}

// endWrite drops what is queued and frees the encoder: nothing more is
// written.
func (s *Stream) endWrite() {
	if s.wr != nil {
		s.wr.Close()
	}
}

// endRead frees the decoder's buffers: nothing more is read. A Read
// waiting returns first, its stream closed or reset.
func (s *Stream) endRead() {
	if s.rd != nil {
		s.rmu.Lock()
		s.rd.Close()
		s.rmu.Unlock()
	}
}
