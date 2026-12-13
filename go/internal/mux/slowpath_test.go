package mux

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// answerAfter returns each ping's pong after delay, on the wire, without
// waiting for the session in between.
func answerAfter(raw *pipe, data []byte, delay time.Duration) {
	payload := append([]byte(nil), data...)
	go func() {
		time.Sleep(delay)
		_ = raw.WriteRecord(context.Background(), appendFrame(nil, frame{typ: framePong, data: payload}))
	}()
}

// A path slower than the 2 s keepalive supersedes every ping before its pong
// returns. Up to the 4 s heartbeat deadline the pong still gives a sample;
// past it, a miss and no sample.
func TestSlowPathSamples(t *testing.T) {
	for _, tc := range []struct {
		rtt     time.Duration
		samples bool
	}{
		{1900 * time.Millisecond, true},
		{2100 * time.Millisecond, true},
		{3600 * time.Millisecond, true},
		{3990 * time.Millisecond, true},
		{4500 * time.Millisecond, false},
	} {
		t.Run(tc.rtt.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				local, raw := newPipe()
				cfg := testConfig
				cfg.KeepAlive = 2 * time.Second
				s := New(local, cfg)
				defer s.Close()
				start := time.Now()
				for time.Since(start) < 20*time.Second {
					answerAfter(raw, nextPing(t, raw).data, tc.rtt)
				}
				time.Sleep(5 * time.Second)
				synctest.Wait()
				missed, _, _ := s.PathCounters()
				got, n := s.RTTSample()
				if tc.samples {
					if n < 8 || got != tc.rtt || missed != 0 {
						t.Fatalf("samples %d, last %v, missed %d", n, got, missed)
					}
					return
				}
				if n != 0 || missed < 8 {
					t.Fatalf("samples %d, missed %d", n, missed)
				}
			})
		})
	}
}

// The pong of a ping whose deadline has passed was counted as a miss and
// must not also be a sample, even when that ping is still the current one.
func TestLatePongIsAMissNotASample(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, raw := newPipe()
		cfg := testConfig
		cfg.KeepAlive = time.Minute
		s := New(local, cfg)
		defer s.Close()
		first := nextPing(t, raw)
		time.Sleep(5 * time.Second)
		if missed, _, _ := s.PathCounters(); missed != 1 {
			t.Fatalf("missed %d before the pong", missed)
		}
		pong(t, raw, first.data)
		missed, _, _ := s.PathCounters()
		if _, n := s.RTTSample(); n != 0 || missed != 1 {
			t.Fatalf("samples %d, missed %d", n, missed)
		}
		// The next ping is measured normally.
		s.Measure(0)
		second := nextPing(t, raw)
		time.Sleep(30 * time.Millisecond)
		pong(t, raw, second.data)
		missed, _, _ = s.PathCounters()
		if got, n := s.RTTSample(); n != 1 || got != 30*time.Millisecond || missed != 1 {
			t.Fatalf("sample %v, samples %d, missed %d", got, n, missed)
		}
	})
}

// One pong answers one ping: it is either a sample or a miss, never both,
// and the same pong repeated gives nothing more.
func TestPongCountsOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, raw := newPipe()
		cfg := testConfig
		cfg.KeepAlive = 2 * time.Second
		s := New(local, cfg)
		defer s.Close()
		first := nextPing(t, raw)
		time.Sleep(2 * time.Second)
		nextPing(t, raw)
		time.Sleep(time.Second)
		pong(t, raw, first.data)
		pong(t, raw, first.data)
		missed, _, _ := s.PathCounters()
		if got, n := s.RTTSample(); n != 1 || got != 3*time.Second || missed != 0 {
			t.Fatalf("sample %v, samples %d, missed %d", got, n, missed)
		}
	})
}

// A probe keeps one ping object across keepalives. Its miss belongs to the
// payload that missed: the next payload's pong is sampled.
func TestProbeKeepsNoStaleMiss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, raw := newPipe()
		cfg := testConfig
		cfg.KeepAlive = 15 * time.Second
		s := New(local, cfg)
		defer s.Close()
		pong(t, raw, nextPing(t, raw).data)
		result := make(chan error, 1)
		go func() { result <- s.Probe(t.Context(), time.Minute) }()
		nextPing(t, raw)
		time.Sleep(5 * time.Second)
		if missed, _, _ := s.PathCounters(); missed != 1 {
			t.Fatalf("missed %d", missed)
		}
		time.Sleep(10 * time.Second)
		second := nextPing(t, raw)
		time.Sleep(100 * time.Millisecond)
		pong(t, raw, second.data)
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		if got, n := s.RTTSample(); n != 2 || got != 100*time.Millisecond {
			t.Fatalf("sample %v, samples %d", got, n)
		}
	})
}

// With all four heartbeat slots full the current ping is untracked. Its pong
// is a sample only inside the same 4 s deadline as a tracked ping's; later it
// is no sample, and it was never counted as a loss, so it is no miss either.
func TestUntrackedPingSamplesWithinTheDeadline(t *testing.T) {
	for _, tc := range []struct {
		wait    time.Duration
		samples uint64
	}{{3900 * time.Millisecond, 1}, {5 * time.Second, 0}} {
		t.Run(tc.wait.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				local, raw := newPipe()
				cfg := testConfig
				cfg.KeepAlive = time.Minute
				s := New(local, cfg)
				defer s.Close()
				nextPing(t, raw)
				for range 3 {
					s.Measure(0)
					nextPing(t, raw)
				}
				// The fifth ping finds every slot taken.
				s.Measure(0)
				untracked := nextPing(t, raw)
				time.Sleep(tc.wait)
				_, before := s.RTTSample()
				missedBefore, _, _ := s.PathCounters()
				pong(t, raw, untracked.data)
				missed, _, _ := s.PathCounters()
				got, n := s.RTTSample()
				if n-before != tc.samples || (tc.samples == 1 && got != tc.wait) {
					t.Fatalf("sample %v, %d new samples, want %d", got, n-before, tc.samples)
				}
				if tc.samples == 0 && missed != missedBefore {
					t.Fatalf("the untracked ping was counted as a miss: %d -> %d", missedBefore, missed)
				}
			})
		})
	}
}

// A pong that arrives after its own slot expired finds the expiry itself:
// nothing called PathCounters first. It is one miss, never a sample, and the
// same holds when a later ping has replaced it.
func TestLatePongExpiresItsOwnSlot(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		name := "current"
		if replaced {
			name = "replaced"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				local, raw := newPipe()
				cfg := testConfig
				cfg.KeepAlive = time.Minute
				s := New(local, cfg)
				defer s.Close()
				first := nextPing(t, raw)
				if replaced {
					s.Measure(0)
					nextPing(t, raw)
				}
				time.Sleep(5 * time.Second)
				pong(t, raw, first.data)
				missed, _, _ := s.PathCounters()
				if _, n := s.RTTSample(); n != 0 {
					t.Fatalf("late pong gave %d samples", n)
				}
				want := uint64(1)
				if replaced {
					want = 2
				}
				if missed != want {
					t.Fatalf("missed %d, want %d", missed, want)
				}
				// Its repeat gives nothing more.
				pong(t, raw, first.data)
				if again, _, _ := s.PathCounters(); again != missed {
					t.Fatalf("repeat changed misses: %d -> %d", missed, again)
				}
				if _, n := s.RTTSample(); n != 0 {
					t.Fatal("repeat gave a sample")
				}
			})
		})
	}
}
