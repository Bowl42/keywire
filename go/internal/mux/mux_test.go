package mux

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// pipe is an in-memory Records pair with bounded queues.
type pipe struct {
	in, out   chan []byte
	closeOnce *sync.Once
	closed    chan struct{}
}

func newPipe() (*pipe, *pipe) { return newPipePair(16) }

func newPipePair(depth int) (*pipe, *pipe) {
	a, b := make(chan []byte, depth), make(chan []byte, depth)
	once, closed := &sync.Once{}, make(chan struct{})
	return &pipe{in: a, out: b, closeOnce: once, closed: closed},
		&pipe{in: b, out: a, closeOnce: once, closed: closed}
}

func (p *pipe) ReadRecord(ctx context.Context) ([]byte, error) {
	// Records written before the close still arrive, as over a socket.
	select {
	case b := <-p.in:
		return b, nil
	default:
	}
	select {
	case b := <-p.in:
		return b, nil
	case <-p.closed:
		// Both may be ready at once: what was written comes first.
		select {
		case b := <-p.in:
			return b, nil
		default:
		}
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (p *pipe) WriteRecord(ctx context.Context, b []byte) error {
	select {
	case p.out <- append([]byte(nil), b...):
		return nil
	case <-p.closed:
		return io.ErrClosedPipe
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *pipe) Close() error {
	p.closeOnce.Do(func() { close(p.closed) })
	return nil
}

var testConfig = Config{MaxStreams: 8, AcceptBacklog: 4, KeepAlive: time.Hour, Timeout: time.Hour, StallTimeout: time.Hour}

func sessions(t *testing.T) (*Session, *Session) {
	return sessionsWith(t, testConfig, testConfig)
}

func sessionsWith(t *testing.T, da, db Config) (*Session, *Session) {
	t.Helper()
	a, b := newPipe()
	da.Dialer = true
	sa, sb := New(a, da), New(b, db)
	t.Cleanup(func() { sa.Close(); sb.Close() })
	return sa, sb
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestEchoLargerThanWindow(t *testing.T) {
	a, b := sessions(t)
	payload := make([]byte, 5*StreamWindow+123)
	_, _ = rand.Read(payload)

	go func() {
		st, err := b.AcceptStream(ctx(t))
		if err != nil {
			return
		}
		_, _ = io.Copy(st, st)
		_ = st.CloseWrite()
	}()

	st, err := a.OpenStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = st.Write(payload)
		_ = st.CloseWrite()
	}()
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %d bytes", len(got))
	}
}

func TestWriterBlocksAtWindow(t *testing.T) {
	a, b := sessions(t)
	st, err := a.OpenStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	peer, err := b.AcceptStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}

	wrote := make(chan int, 1)
	go func() {
		n, _ := st.Write(make([]byte, StreamWindow+1))
		wrote <- n
	}()
	select {
	case n := <-wrote:
		t.Fatalf("write of %d bytes finished without the reader consuming", n)
	case <-time.After(100 * time.Millisecond):
	}
	if _, err := io.ReadFull(peer, make([]byte, StreamWindow+1)); err != nil {
		t.Fatal(err)
	}
	if n := <-wrote; n != StreamWindow+1 {
		t.Fatalf("wrote %d", n)
	}
}

// A receiver with wider windows grants the rest with the first credit it
// returns, and then takes that much without reading, and no more.
func TestWiderWindows(t *testing.T) {
	wide := testConfig
	wide.StreamWindow, wide.ConnWindow = 4*StreamWindow, 2*ConnWindow
	a, b := sessionsWith(t, testConfig, wide)
	st, err := a.OpenStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	peer, err := b.AcceptStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	// Consuming one batch of the initial connection window widens both.
	first := grantBatch(ConnWindow)
	if _, err := st.Write(make([]byte, first-1)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(peer, make([]byte, first)); err != nil {
		t.Fatal(err)
	}
	// Unreturned credit stays below one batch of the wider window, so this
	// much fits, and a batch more does not.
	widened := wide.StreamWindow - grantBatch(wide.StreamWindow)
	wrote := make(chan error, 1)
	go func() {
		_, err := st.Write(make([]byte, widened))
		wrote <- err
	}()
	select {
	case err := <-wrote:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the wider window did not arrive")
	}
	go func() {
		_, err := st.Write(make([]byte, grantBatch(wide.StreamWindow)+1))
		wrote <- err
	}()
	select {
	case err := <-wrote:
		t.Fatalf("wrote beyond the wider window: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if _, err := io.ReadFull(peer, make([]byte, wide.StreamWindow+1)); err != nil {
		t.Fatal(err)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
}

// A receiver holds the peer to the window it granted, wide or not.
func TestDataBeyondWiderWindow(t *testing.T) {
	raw, b := newPipe()
	cfg := testConfig
	cfg.StreamWindow = 2 * StreamWindow
	s := New(b, cfg)
	defer s.Close()
	go drain(raw)
	frames := append([]frame{open(1)}, fill(1, StreamWindow+1)...)
	for _, f := range frames {
		if err := raw.WriteRecord(ctx(t), appendFrame(nil, f)); err != nil {
			break
		}
	}
	select {
	case <-s.Done():
		if !errors.Is(s.Err(), ErrProtocol) {
			t.Fatalf("got %v, want ErrProtocol", s.Err())
		}
	case <-time.After(time.Second):
		t.Fatal("data beyond the granted window not detected")
	}
}

func TestStreamLimit(t *testing.T) {
	peer := testConfig
	peer.AcceptBacklog = testConfig.MaxStreams
	a, _ := sessionsWith(t, testConfig, peer)
	for range testConfig.MaxStreams {
		if _, err := a.OpenStream(ctx(t)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.OpenStream(ctx(t)); !errors.Is(err, ErrTooManyStreams) {
		t.Fatalf("got %v, want ErrTooManyStreams", err)
	}
}

func TestBacklogRefuses(t *testing.T) {
	a, _ := sessions(t)
	var last *Stream
	for range testConfig.AcceptBacklog + 1 {
		st, err := a.OpenStream(ctx(t))
		if err != nil {
			t.Fatal(err)
		}
		last = st
	}
	if _, err := last.Read(make([]byte, 1)); !isReset(err, CodeRefused) {
		t.Fatalf("got %v, want refused", err)
	}
}

func TestResetReachesPeer(t *testing.T) {
	a, b := sessions(t)
	st, err := a.OpenStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	peer, err := b.AcceptStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	st.Reset(42)
	if _, err := peer.Read(make([]byte, 1)); !isReset(err, 42) {
		t.Fatalf("got %v, want reset 42", err)
	}
	if _, err := st.Write([]byte("x")); err == nil {
		t.Fatal("write after reset succeeded")
	}
}

func TestResetBeforeOpenIsWrittenKeepsPeer(t *testing.T) {
	a, b := sessions(t)
	for range 500 {
		st, err := a.OpenStream(ctx(t))
		if err != nil {
			t.Fatal(err)
		}
		st.Reset(CodeCancel)
		if peer, ok := tryAccept(b); ok {
			peer.Reset(CodeCancel)
		}
	}
	st, err := a.OpenStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	for {
		peer, err := b.AcceptStream(ctx(t))
		if err != nil {
			t.Fatalf("peer failed: %v", err)
		}
		if peer.id == st.id {
			return
		}
		peer.Reset(CodeCancel)
	}
}

func tryAccept(s *Session) (*Stream, bool) {
	select {
	case st := <-s.accept:
		return st, true
	default:
		return nil, false
	}
}

func TestCloseUnblocksStreams(t *testing.T) {
	a, b := sessions(t)
	st, err := a.OpenStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.AcceptStream(ctx(t)); err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() {
		_, err := st.Read(make([]byte, 1))
		errc <- err
	}()
	b.Close()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("read returned no error")
		}
	case <-time.After(time.Second):
		t.Fatal("read still blocked after the peer closed")
	}
}

func TestKeepAliveTimeout(t *testing.T) {
	a, _ := newPipe()
	cfg := testConfig
	cfg.KeepAlive, cfg.Timeout = 10*time.Millisecond, 50*time.Millisecond
	s := New(a, cfg) // nobody answers on the other end
	defer s.Close()
	select {
	case <-s.Done():
		if !errors.Is(s.Err(), ErrTimeout) {
			t.Fatalf("got %v, want ErrTimeout", s.Err())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("silent peer not detected")
	}
}

// TestKeepAliveAnswered runs in a synctest bubble: a runner that stalls
// for longer than the timeout must not count as a silent peer.
func TestKeepAliveAnswered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := newPipe()
		cfg := testConfig
		cfg.KeepAlive, cfg.Timeout = 10*time.Millisecond, 50*time.Millisecond
		da := cfg
		da.Dialer = true
		sa, sb := New(a, da), New(b, cfg)
		defer sa.Close()
		defer sb.Close()
		select {
		case <-sa.Done():
			t.Fatalf("session closed: %v", sa.Err())
		case <-time.After(200 * time.Millisecond):
		}
	})
}

// writeStreams writes a full stream window on each of n new streams.
func writeStreams(t *testing.T, s *Session, n int) chan error {
	errc := make(chan error, n)
	for range n {
		st, err := s.OpenStream(ctx(t))
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			_, err := st.Write(make([]byte, StreamWindow))
			errc <- err
		}()
	}
	return errc
}

func TestStalledPeerCloses(t *testing.T) {
	cfg := testConfig
	cfg.StallTimeout = 50 * time.Millisecond
	peer := testConfig
	peer.AcceptBacklog = 8
	a, _ := sessionsWith(t, cfg, peer) // the peer never reads
	writeStreams(t, a, ConnWindow/StreamWindow+1)
	select {
	case <-a.Done():
		if !errors.Is(a.Err(), ErrStalled) {
			t.Fatalf("got %v, want ErrStalled", a.Err())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stalled peer not detected")
	}
}

// TestSlowReaderNotStalled runs in a synctest bubble, so the stall timeout
// measures the reader's pace and not the runner's.
func TestSlowReaderNotStalled(t *testing.T) {
	synctest.Test(t, testSlowReaderNotStalled)
}

func testSlowReaderNotStalled(t *testing.T) {
	const streams = ConnWindow/StreamWindow + 2
	cfg := testConfig
	cfg.StallTimeout = 150 * time.Millisecond
	peer := testConfig
	peer.AcceptBacklog = streams
	a, b := sessionsWith(t, cfg, peer)
	// The readers end with the sessions, inside the bubble.
	var readers sync.WaitGroup
	defer readers.Wait()
	defer a.Close()
	defer b.Close()
	errc := writeStreams(t, a, streams)
	for range streams {
		st, err := b.AcceptStream(ctx(t))
		if err != nil {
			t.Fatal(err)
		}
		readers.Go(func() {
			buf := make([]byte, 16<<10)
			for {
				time.Sleep(10 * time.Millisecond)
				if _, err := st.Read(buf); err != nil {
					return
				}
			}
		})
	}
	// Writing past the connection window takes several stall periods at
	// the reader's pace, but credit keeps arriving.
	for range streams {
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
	}
}

func open(id uint64) frame { return frame{typ: frameOpen, stream: id} }

func data(id uint64, n int) frame { return frame{typ: frameData, stream: id, data: make([]byte, n)} }

// fill sends n bytes on stream id in maximal records.
func fill(id uint64, n int) []frame {
	var out []frame
	for ; n > 0; n -= min(n, MaxRecord-dataHeader) {
		out = append(out, data(id, min(n, MaxRecord-dataHeader)))
	}
	return out
}

func TestProtocolViolations(t *testing.T) {
	var connFlood []frame
	for id := uint64(1); id <= 9; id += 2 {
		connFlood = append(connFlood, open(id))
		connFlood = append(connFlood, fill(id, StreamWindow)...)
	}
	tests := []struct {
		name   string
		frames []frame
	}{
		{"data beyond stream window", append([]frame{open(1)}, fill(1, StreamWindow+1)...)},
		{"data beyond connection window", connFlood},
		{"stream window beyond maximum", []frame{open(1), {typ: frameWindow, stream: 1, n: MaxStreamWindow - StreamWindow + 1}}},
		{"connection window beyond maximum", []frame{{typ: frameWindow, stream: 0, n: MaxConnWindow - ConnWindow + 1}}},
		{"open with our parity", []frame{open(2)}},
		{"reused stream id", []frame{open(3), open(1)}},
		{"frame for unopened stream", []frame{data(5, 1)}},
		{"data after close", []frame{open(1), {typ: frameClose, stream: 1}, data(1, 1)}},
		{"open after goaway", []frame{open(1), {typ: frameGoAway}, open(3)}},
		{"duplicate goaway", []frame{open(1), {typ: frameGoAway}, {typ: frameGoAway}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, b := newPipe()
			cfg := testConfig
			cfg.AcceptBacklog = 8
			s := New(b, cfg)
			defer s.Close()
			go drain(raw)
			for _, f := range tt.frames {
				if err := raw.WriteRecord(ctx(t), appendFrame(nil, f)); err != nil {
					break
				}
			}
			select {
			case <-s.Done():
				if !errors.Is(s.Err(), ErrProtocol) {
					t.Fatalf("got %v, want ErrProtocol", s.Err())
				}
			case <-time.After(time.Second):
				t.Fatal("violation not detected")
			}
		})
	}
}

func TestRefusalFloodCloses(t *testing.T) {
	raw, b := newPipe()
	cfg := testConfig
	cfg.AcceptBacklog = 0
	s := New(b, cfg)
	defer s.Close()
	// Never read what s writes, so its refusals pile up.
	go func() {
		for id := uint64(1); ; id += 2 {
			if raw.WriteRecord(context.Background(), appendFrame(nil, open(id))) != nil {
				return
			}
		}
	}()
	select {
	case <-s.Done():
		if !errors.Is(s.Err(), ErrProtocol) {
			t.Fatalf("got %v, want ErrProtocol", s.Err())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("flood not detected")
	}
}

func TestParseFrameRejectsMalformed(t *testing.T) {
	for _, b := range [][]byte{
		{},
		{byte(frameData)},
		{byte(framePing), 0, 1, 2},
		{byte(framePing), 1, 0, 0, 0, 0, 0, 0, 0, 0},
		{byte(frameData), 0, 1, 'x'},
		{byte(frameData), 1, 5, 'x'},
		{byte(frameOpen), 0},
		{byte(frameReset), 0, 1},
		{byte(frameWindow), 1},
		{99, 1},
	} {
		if _, _, err := parseFrame(b); err == nil {
			t.Errorf("parseFrame(%x) accepted", b)
		}
	}
}

func TestSmallWritesShareRecords(t *testing.T) {
	a, b := newPipe()
	counting := &countingRecords{pipe: a}
	da := testConfig
	da.Dialer = true
	sa, sb := New(counting, da), New(b, testConfig)
	defer sa.Close()
	defer sb.Close()

	st, err := sa.OpenStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	const writes = 1000
	for range writes {
		if _, err := st.Write([]byte("0123456789")); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.CloseWrite()
	peer, err := sb.AcceptStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(peer)
	if err != nil || len(got) != writes*10 {
		t.Fatalf("read %d bytes, %v", len(got), err)
	}
	// Unshared, they would take a record each. How many share one depends
	// on when the write loop runs, and a loaded machine runs it more often.
	if n := counting.n.Load(); n > writes/4 {
		t.Fatalf("%d writes took %d records", writes, n)
	}
}

func TestResetReturnsConnectionCredit(t *testing.T) {
	peer := testConfig
	peer.AcceptBacklog = 8
	a, b := sessionsWith(t, testConfig, peer)
	// Fill the connection window with output the peer never reads, then
	// reset those streams: their credit must return to the connection.
	var stuck []*Stream
	for range ConnWindow / StreamWindow {
		st, err := a.OpenStream(ctx(t))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Write(make([]byte, StreamWindow)); err != nil {
			t.Fatal(err)
		}
		stuck = append(stuck, st)
	}
	for _, st := range stuck {
		st.Reset(CodeCancel)
	}
	st, err := a.OpenStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := st.Write(make([]byte, StreamWindow))
		done <- err
	}()
	go func() {
		for {
			p, err := b.AcceptStream(ctx(t))
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, p) }()
		}
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("connection credit leaked by reset streams")
	}
}

type countingRecords struct {
	*pipe
	n atomic.Int64
}

func (c *countingRecords) WriteRecord(ctx context.Context, b []byte) error {
	c.n.Add(1)
	return c.pipe.WriteRecord(ctx, b)
}

func drain(p *pipe) {
	for {
		if _, err := p.ReadRecord(context.Background()); err != nil {
			return
		}
	}
}

func isReset(err error, code uint64) bool {
	var r *ResetError
	return errors.As(err, &r) && r.Code == code
}

// A record the read loop holds as the session closes opens nothing: a
// stream made after the close would never be told of it, and its reader
// would wait forever.
func TestRecordAfterCloseOpensNothing(t *testing.T) {
	var services [CoreServices]func(*Stream)
	served := make(chan *Stream, 1)
	services[1] = func(st *Stream) { served <- st }
	cfg := testConfig
	cfg.Services = services
	cfg.ServiceTimeout = time.Second
	_, b := sessionsWith(t, testConfig, cfg)
	b.Close()
	record := appendFrame(nil, frame{typ: frameOpen, stream: 1})
	record = appendFrame(record, frame{typ: frameData, stream: 1, data: []byte{1}})
	if err := b.handleRecord(record); err == nil {
		t.Fatal("a closed session took a record")
	}
	b.mu.Lock()
	open := len(b.streams)
	b.mu.Unlock()
	select {
	case st := <-served:
		t.Fatalf("a closed session served stream %d", st.ID())
	default:
	}
	if open != 0 || len(b.accept) != 0 {
		t.Fatalf("a closed session holds %d streams, %d to accept", open, len(b.accept))
	}
}

func TestAfterClose(t *testing.T) {
	a, _ := sessions(t)
	ran := make(chan struct{}, 2)
	a.AfterClose(func() {
		select {
		case <-a.Done():
		default:
			t.Error("ran before Done")
		}
		ran <- struct{}{}
	})
	select {
	case <-ran:
		t.Fatal("ran before close")
	case <-time.After(20 * time.Millisecond):
	}
	a.Close()
	<-ran
	a.AfterClose(func() { ran <- struct{}{} })
	<-ran
}

// A prepared session hands no stream on before Start, so its owner can
// hold the session before any handler sees the owner.
func TestPreparedSessionReadsNothingBeforeStart(t *testing.T) {
	raw, b := newPipe()
	go drain(raw)
	if err := raw.WriteRecord(ctx(t), appendFrame(nil, open(1))); err != nil {
		t.Fatal(err)
	}
	s := Prepare(b, testConfig)
	defer s.Close()
	accept, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := s.AcceptStream(accept); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a stream came before Start: %v", err)
	}
	s.Start()
	if _, err := s.AcceptStream(ctx(t)); err != nil {
		t.Fatal(err)
	}
}
