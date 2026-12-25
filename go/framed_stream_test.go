package keywire

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"

	"github.com/openvandra/keywire/go/internal/mux"
)

type frameInput struct {
	*bytes.Reader
	closed    bool
	readBytes int
}

func (f *frameInput) Read(b []byte) (int, error) {
	if f.closed {
		return 0, io.ErrClosedPipe
	}
	n, err := f.Reader.Read(b)
	f.readBytes += n
	return n, err
}
func (f *frameInput) Write(b []byte) (int, error) { return len(b), nil }
func (f *frameInput) Close() error                { f.closed = true; return nil }

func TestFramedStreamRejectsOversizeBeforeBody(t *testing.T) {
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], ^uint32(0))
	input := &frameInput{Reader: bytes.NewReader(append(header[:], []byte("unread")...))}
	path := newFramedStream(input)
	buf := make([]byte, 0, 8)
	if _, err := path.ReadInto(t.Context(), buf); err == nil {
		t.Fatal("accepted oversize frame")
	}
	if input.readBytes != 4 || !input.closed || cap(buf) != 8 {
		t.Fatalf("read=%d closed=%v capacity=%d", input.readBytes, input.closed, cap(buf))
	}
	if _, err := path.ReadInto(t.Context(), nil); err == nil {
		t.Fatal("failed path remained readable")
	}
}

func TestFramedStreamTruncated(t *testing.T) {
	for _, data := range [][]byte{{0, 0}, {0, 0, 0, 3, 'a'}} {
		input := &frameInput{Reader: bytes.NewReader(data)}
		if _, err := newFramedStream(input).ReadInto(t.Context(), nil); err == nil || !input.closed {
			t.Fatalf("truncated frame: %v, closed=%v", err, input.closed)
		}
	}
}

func TestFramedStreamRoundTrip(t *testing.T) {
	a, b := net.Pipe()
	p, q := newFramedStream(a), newFramedStream(b)
	t.Cleanup(func() { _ = p.Close(); _ = q.Close() })
	ctx := testCtx(t)
	written := make(chan error, 1)
	go func() {
		for _, msg := range [][]byte{nil, []byte("hello"), bytes.Repeat([]byte{7}, maxWireMessage)} {
			if err := p.Write(ctx, msg); err != nil {
				written <- err
				return
			}
		}
		written <- nil
	}()
	buf := make([]byte, 0, maxWireMessage)
	for _, want := range [][]byte{nil, []byte("hello"), bytes.Repeat([]byte{7}, maxWireMessage)} {
		got, err := q.ReadInto(ctx, buf)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("length %d: %v", len(got), err)
		}
		if len(got) > 0 && &got[0] != &buf[:cap(buf)][0] {
			t.Fatal("caller buffer not reused")
		}
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
}

func connPaths(t *testing.T, ctx context.Context, a, b msgPath) (*Conn, *Conn) {
	t.Helper()
	local, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	remote, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		conn *Conn
		err  error
	}
	accepted := make(chan result, 1)
	go func() {
		hs, peer, err := acceptHandshake(ctx, ctx, b, Config{App: testApp, Network: testNetwork, Keypair: remote, Roster: networkRoster(t, testNetwork, local.Public)}, false)
		if err != nil {
			accepted <- result{err: err}
			return
		}
		accepted <- result{conn: newConn(b, hs, peer, false, DefaultLimits(), nil)}
	}()
	hs, err := dialHandshake(ctx, a, testApp, testNetwork, local, remote.Public, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	c := newConn(a, hs, Peer{Key: remote.Public}, true, DefaultLimits(), nil)
	r := <-accepted
	if r.err != nil {
		t.Fatal(r.err)
	}
	t.Cleanup(func() { _ = c.Close(); _ = r.conn.Close() })
	return c, r.conn
}

func TestConnInsideFramedStream(t *testing.T) {
	ctx := testCtx(t)
	a, b := net.Pipe()
	outer, peer := connPaths(t, ctx, newFramedStream(a), newFramedStream(b))
	incomingPath := make(chan *mux.Stream, 1)
	peer.registerService(3, func(st *mux.Stream) { incomingPath <- st })
	st, err := outer.openServiceStream(ctx, 3)
	if err != nil {
		t.Fatal(err)
	}
	var ps *mux.Stream
	select {
	case ps = <-incomingPath:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	inner, remote := connPaths(t, ctx, newFramedStream(st), newFramedStream(ps))
	app, err := inner.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := remote.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.Write([]byte("nested request")); err != nil {
		t.Fatal(err)
	}
	if err := app.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(incoming)
	if err != nil || string(got) != "nested request" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := incoming.Write([]byte("nested reply")); err != nil {
		t.Fatal(err)
	}
	if err := incoming.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err = io.ReadAll(app)
	if err != nil || string(got) != "nested reply" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestFramedStreamCancellation(t *testing.T) {
	for _, write := range []bool{false, true} {
		a, b := net.Pipe()
		path := newFramedStream(a)
		ctx, cancel := context.WithCancel(t.Context())
		finished := make(chan error, 1)
		go func() {
			if write {
				finished <- path.Write(ctx, []byte("blocked"))
			} else {
				_, err := path.ReadInto(ctx, nil)
				finished <- err
			}
		}()
		cancel()
		select {
		case err := <-finished:
			if err == nil {
				t.Fatal("cancelled operation succeeded")
			}
		case <-testCtx(t).Done():
			t.Fatal("cancellation left the path blocked")
		}
		_ = b.Close()
	}
}

func TestFramedStreamRejectsOversizeWrite(t *testing.T) {
	input := &frameInput{Reader: bytes.NewReader(nil)}
	path := newFramedStream(input)
	if err := path.Write(t.Context(), make([]byte, maxWireMessage+1)); err == nil || !input.closed {
		t.Fatalf("oversize write: %v, closed=%v", err, input.closed)
	}
}
