package mux

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// silentPipe is a Records whose path can go silent and come back: while
// down, what is written waits, as in a socket's buffers, and nothing
// arrives.
type silentPipe struct {
	*pipe
	mu   sync.Mutex
	up   chan struct{}
	down bool
}

func silentPipes() (*silentPipe, *silentPipe, func(bool)) {
	a, b := newPipe()
	sa, sb := &silentPipe{pipe: a, up: make(chan struct{})}, &silentPipe{pipe: b, up: make(chan struct{})}
	set := func(down bool) {
		for _, p := range []*silentPipe{sa, sb} {
			p.mu.Lock()
			if p.down && !down {
				close(p.up)
				p.up = make(chan struct{})
			}
			p.down = down
			p.mu.Unlock()
		}
	}
	return sa, sb, set
}

func (p *silentPipe) WriteRecord(ctx context.Context, b []byte) error {
	for {
		p.mu.Lock()
		down, up := p.down, p.up
		p.mu.Unlock()
		if !down {
			return p.pipe.WriteRecord(ctx, b)
		}
		select {
		case <-up:
		case <-p.closed:
			return io.ErrClosedPipe
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// keepConfig has Go's default timings, with a kept bound short enough to
// pass in a test.
var keepConfig = Config{MaxStreams: 8, AcceptBacklog: 4, KeepAlive: 15 * time.Second, Timeout: 45 * time.Second, KeptTimeout: 10 * time.Minute, StallTimeout: 30 * time.Second}

// keptPair connects two sessions over a path that can go silent, with one
// stream between them, marked with Keep at both ends if keep.
func keptPair(t *testing.T, cfg Config, keep bool) (a, b *Session, sa, sb *Stream, set func(bool), raw *silentPipe) {
	t.Helper()
	pa, pb, set := silentPipes()
	da := cfg
	da.Dialer = true
	a, b = New(pa, da), New(pb, cfg)
	t.Cleanup(func() { a.Close(); b.Close() })
	sa, err := a.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sa.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	sb, err = b.AcceptStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(sb, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	if keep {
		sa.Keep()
		sb.Keep()
	}
	return a, b, sa, sb, set, pa
}

// A stream marked with Keep outlives a path silent for far longer than the
// idle Timeout, and carries on as it comes back; silent past KeptTimeout,
// the session ends.
func TestKeptSessionOutlivesSilence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b, sa, sb, set, _ := keptPair(t, keepConfig, true)
		set(true)
		// Written while the path is silent, it waits to be sent.
		if _, err := sa.Write([]byte("answer")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		for _, s := range []*Session{a, b} {
			if s.Err() != nil {
				t.Fatalf("silence of 5 min cut a kept session: %v", s.Err())
			}
			if !s.Overdue() {
				t.Fatal("a kept session silent past Timeout is not overdue")
			}
		}
		set(false)
		buf := make([]byte, 6)
		if _, err := io.ReadFull(sb, buf); err != nil || string(buf) != "answer" {
			t.Fatalf("read %q, %v", buf, err)
		}
		synctest.Wait()
		if a.Overdue() || b.Overdue() {
			t.Fatal("still overdue once the peer is heard again")
		}
		set(true)
		time.Sleep(keepConfig.KeptTimeout - keepConfig.KeepAlive)
		synctest.Wait()
		if a.Err() != nil {
			t.Fatalf("ended before KeptTimeout: %v", a.Err())
		}
		time.Sleep(2 * keepConfig.KeepAlive)
		synctest.Wait()
		if !timedOut(a, b) {
			t.Fatalf("silent past KeptTimeout: %v, %v", a.Err(), b.Err())
		}
	})
}

// timedOut reports two sessions over one path ended, the first of them
// for silence: its end closes the path under the other.
func timedOut(a, b *Session) bool {
	return a.Err() != nil && b.Err() != nil && (errors.Is(a.Err(), ErrTimeout) || errors.Is(b.Err(), ErrTimeout))
}

// A session carrying no stream marked with Keep still ends at Timeout, as
// does a kept one once its kept streams end.
func TestUnkeptSessionEndsAtTimeout(t *testing.T) {
	for _, keep := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a, b, sa, _, set, _ := keptPair(t, keepConfig, keep)
			set(true)
			if keep {
				time.Sleep(5 * time.Minute)
				synctest.Wait()
				if a.Err() != nil {
					t.Fatal(a.Err())
				}
				sa.Reset(CodeCancel)
				time.Sleep(keepConfig.KeepAlive + time.Second)
			} else {
				time.Sleep(keepConfig.Timeout - time.Second)
				synctest.Wait()
				if a.Err() != nil {
					t.Fatalf("ended before Timeout: %v", a.Err())
				}
				time.Sleep(keepConfig.KeepAlive + time.Second)
			}
			synctest.Wait()
			if !timedOut(a, b) {
				t.Fatalf("keep %v: session silent past Timeout survived: %v, %v", keep, a.Err(), b.Err())
			}
		})
	}
}

// The transport failing ends a kept session at once.
func TestKeptSessionEndsOnTransportError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b, _, _, set, raw := keptPair(t, keepConfig, true)
		set(true)
		start := time.Now()
		_ = raw.Close()
		synctest.Wait()
		if a.Err() == nil || b.Err() == nil || errors.Is(a.Err(), ErrTimeout) || time.Since(start) != 0 {
			t.Fatalf("a closed path left the session: %v, %v", a.Err(), b.Err())
		}
	})
}

// A peer silent all along has not stopped reading: a kept session whose
// writers wait for connection credit is not stalled while the peer is
// silent, but is once it is heard and still grants none.
func TestKeptSessionNotStalledWhileSilent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := keepConfig
		cfg.AcceptBacklog = ConnWindow/StreamWindow + 2
		a, _, _, _, set, _ := keptPair(t, cfg, true)
		set(true)
		errc := writeStreams(t, a, ConnWindow/StreamWindow+1)
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if a.Err() != nil {
			t.Fatalf("a silent path stalled a kept session: %v", a.Err())
		}
		// The peer is heard again but does not read: its credit for the
		// streams nobody accepts never comes back.
		set(false)
		time.Sleep(cfg.StallTimeout + time.Second)
		synctest.Wait()
		if !errors.Is(a.Err(), ErrStalled) {
			t.Fatalf("got %v, want ErrStalled", a.Err())
		}
		// The writer left without credit fails with the session.
		failed := 0
		for range ConnWindow/StreamWindow + 1 {
			if err := <-errc; err != nil {
				failed++
			}
		}
		if failed == 0 {
			t.Fatal("every write completed on a stalled session")
		}
	})
}
