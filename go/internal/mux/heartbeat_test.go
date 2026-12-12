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
		if _, n := s.RTTSample(); n != 0 {
			t.Fatal("superseded ping changed RTT")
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
