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
