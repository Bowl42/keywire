package keywire

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

// framedStream carries bounded messages over a byte stream. Empty messages
// are valid; their interpretation belongs to the handshake or record layer.
type framedStream struct {
	stream  io.ReadWriteCloser
	header  [4]byte // read side
	writeMu sync.Mutex
	// written is the write side's header, kept here because a local one
	// would escape to the heap through the stream's Write on every message.
	written [4]byte
}

func newFramedStream(stream io.ReadWriteCloser) *framedStream {
	return &framedStream{stream: stream}
}

func (p *framedStream) ReadInto(ctx context.Context, buf []byte) ([]byte, error) {
	return p.ReadPooled(ctx, func() []byte { return buf })
}

// ReadPooled reads the next message into the buffer get returns, which it
// asks for only once the message's length has arrived.
func (p *framedStream) ReadPooled(ctx context.Context, get func() []byte) ([]byte, error) {
	return p.readLimited(ctx, get, maxWireMessage)
}

func (p *framedStream) readLimited(ctx context.Context, get func() []byte, limit uint32) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		_ = p.Close()
		return nil, err
	}
	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() { _ = p.Close() })
		defer stop()
	}
	if _, err := io.ReadFull(p.stream, p.header[:]); err != nil {
		_ = p.Close()
		return nil, err
	}
	length := binary.BigEndian.Uint32(p.header[:])
	if length > limit {
		_ = p.Close()
		return nil, errors.New("keywire: message exceeds limit")
	}
	n := int(length)
	buf := get()
	if cap(buf) < n {
		buf = make([]byte, n)
	}
	buf = buf[:n]
	if _, err := io.ReadFull(p.stream, buf); err != nil {
		_ = p.Close()
		return nil, err
	}
	return buf, nil
}

func (p *framedStream) Write(ctx context.Context, b []byte) error {
	if err := ctx.Err(); err != nil {
		_ = p.Close()
		return err
	}
	if len(b) > maxWireMessage {
		_ = p.Close()
		return errors.New("keywire: message exceeds limit")
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() { _ = p.Close() })
		defer stop()
	}
	binary.BigEndian.PutUint32(p.written[:], uint32(len(b)))
	if _, err := p.stream.Write(p.written[:]); err != nil {
		_ = p.Close()
		return err
	}
	if len(b) == 0 {
		return nil
	}
	if _, err := p.stream.Write(b); err != nil {
		_ = p.Close()
		return err
	}
	return nil
}

// Close tears the path down: a stream under it is reset, not closed
// gracefully, since a path closes on failure or once its connection ends.
func (p *framedStream) Close() error {
	if r, ok := p.stream.(interface{ Reset(uint64) }); ok {
		r.Reset(CodeCancel)
		return nil
	}
	return p.stream.Close()
}
