package mux

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestHeartbeatMissed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, raw := newPipe()
		cfg := testConfig
		cfg.KeepAlive = 2 * time.Second
		s := New(local, cfg)
		defer s.Close()
		check := func(want uint64) {
			t.Helper()
			if got, _, _ := s.PathCounters(); got != want {
				t.Fatalf("missed %d, want %d", got, want)
			}
		}
		first := nextPing(t, raw)
		time.Sleep(2 * time.Second)
		second := nextPing(t, raw)
		check(0)
		time.Sleep(2 * time.Second)
		third := nextPing(t, raw)
		check(1)
		pong(t, raw, first.data)
		check(1)
		time.Sleep(time.Millisecond)
		pong(t, raw, second.data)
		// A late answer to a replaced ping counts, timed from its own send.
		if got, n := s.RTTSample(); n != 1 || got != 2*time.Second+time.Millisecond {
			t.Fatalf("replaced ping: sample %v, count %d", got, n)
		}
		pong(t, raw, third.data)
		time.Sleep(4 * time.Second)
		synctest.Wait()
		check(1)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		check(2)
		check(2)
	})
}

func TestHeartbeatFull(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, raw := newPipe()
		s := New(local, testConfig)
		defer s.Close()
		check := func(missed, samples uint64) {
			t.Helper()
			if got, _, _ := s.PathCounters(); got != missed {
				t.Fatalf("missed %d, want %d", got, missed)
			}
			if got, n := s.RTTSample(); n != samples || got != time.Millisecond {
				t.Fatalf("RTT %v (%d samples), want 1ms (%d samples)", got, n, samples)
			}
		}

		// Fill all four slots at once, then leave a fifth ping unanswered.
		first := nextPing(t, raw)
		for range 3 {
			s.Measure(0)
			nextPing(t, raw)
		}
		time.Sleep(time.Millisecond)
		s.Measure(0)
		nextPing(t, raw)

		// Even without a loss slot, a probe must complete and sample RTT.
		result := make(chan error, 1)
		go func() { result <- s.Probe(t.Context(), time.Second) }()
		extra := nextPing(t, raw)
		time.Sleep(time.Millisecond)
		pong(t, raw, extra.data)
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		check(0, 1)
		time.Sleep(4*time.Second - 2*time.Millisecond)
		check(4, 1)
		check(4, 1)

		// Reuse the first slot. Its previous pong cannot cancel the new
		// deadline, and the unanswered overflow must never count as a loss.
		s.Measure(0)
		nextPing(t, raw)
		time.Sleep(time.Millisecond)
		pong(t, raw, first.data)
		check(4, 1)
		time.Sleep(4*time.Second - time.Millisecond)
		check(5, 1)

		s.Measure(0)
		fresh := nextPing(t, raw)
		time.Sleep(time.Millisecond)
		pong(t, raw, fresh.data)
		time.Sleep(4 * time.Second)
		check(5, 2)
	})
}
