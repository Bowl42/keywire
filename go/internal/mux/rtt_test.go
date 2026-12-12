package mux

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func nextPing(t *testing.T, raw *pipe) frame {
	t.Helper()
	b, err := raw.ReadRecord(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	f, _, err := parseFrame(b)
	if err != nil || f.typ != framePing {
		t.Fatalf("expected ping, got %v: %v", f, err)
	}
	return f
}

func pong(t *testing.T, raw *pipe, payload []byte) {
	t.Helper()
	if err := raw.WriteRecord(context.Background(), appendFrame(nil, frame{typ: framePong, data: payload})); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
}

func TestRTTSamplesMatchingPongs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, raw := newPipe()
		s := New(local, testConfig)
		defer s.Close()
		first := nextPing(t, raw) // The first ping needs no keepalive tick.
		if s.RTT() != 0 {
			t.Fatal("RTT known before pong")
		}
		time.Sleep(80 * time.Millisecond)
		wrong := append([]byte(nil), first.data...)
		wrong[0] ^= 1
		pong(t, raw, wrong)
		if s.RTT() != 0 {
			t.Fatal("mismatched pong sampled")
		}
		pong(t, raw, first.data)
		if s.RTT() != 80*time.Millisecond {
			t.Fatalf("first RTT = %v", s.RTT())
		}
		result := make(chan error, 1)
		go func() { result <- s.Probe(context.Background(), time.Second) }()
		second := nextPing(t, raw)
		time.Sleep(160 * time.Millisecond)
		pong(t, raw, first.data)
		if s.RTT() != 80*time.Millisecond {
			t.Fatal("stale pong sampled")
		}
		pong(t, raw, second.data)
		if err := <-result; err != nil || s.RTT() != 90*time.Millisecond {
			t.Fatalf("probe = %v, smoothed RTT = %v", err, s.RTT())
		}
		pong(t, raw, second.data)
		if s.RTT() != 90*time.Millisecond {
			t.Fatal("duplicate pong sampled")
		}
	})
}

func TestConcurrentProbesSharePing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, raw := newPipe()
		s := New(local, testConfig)
		defer s.Close()
		initial := nextPing(t, raw)
		pong(t, raw, initial.data)
		results := make(chan error, 2)
		for range 2 {
			go func() { results <- s.Probe(context.Background(), time.Second) }()
		}
		synctest.Wait()
		ping := nextPing(t, raw)
		if len(raw.in) != 0 {
			t.Fatal("concurrent probes sent separate pings")
		}
		time.Sleep(10 * time.Millisecond)
		pong(t, raw, ping.data)
		for range 2 {
			if err := <-results; err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestProbeTimeoutFailsSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, _ := newPipe()
		s := New(local, testConfig)
		defer s.Close()
		start := time.Now()
		if err := s.Probe(context.Background(), 3*time.Second); !errors.Is(err, ErrTimeout) {
			t.Fatal(err)
		}
		if time.Since(start) != 3*time.Second || !errors.Is(s.Err(), ErrTimeout) {
			t.Fatalf("timeout after %v: %v", time.Since(start), s.Err())
		}
		select {
		case <-s.Done():
		default:
			t.Fatal("probe left session alive")
		}
	})
}

// A missed probe must not cut the streams marked with Keep: it reports the
// timeout and leaves the session to its idle Timeout.
func TestProbeTimeoutKeepsSessionWithStreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, _ := newPipe()
		s := New(local, testConfig)
		defer s.Close()
		// An unmarked stream, such as a short exchange of the transport's
		// own, keeps nothing.
		if _, err := s.OpenStream(context.Background()); err != nil {
			t.Fatal(err)
		}
		st, err := s.OpenStream(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		st.Keep()
		if err := s.Probe(context.Background(), 3*time.Second); !errors.Is(err, ErrTimeout) {
			t.Fatal(err)
		}
		if s.Err() != nil || st.Failed() {
			t.Fatalf("probe cut a session carrying a stream: %v", s.Err())
		}
		st.Reset(CodeCancel)
		if err := s.Probe(context.Background(), 3*time.Second); !errors.Is(err, ErrTimeout) || !errors.Is(s.Err(), ErrTimeout) {
			t.Fatalf("idle session survived a missed probe: %v, %v", err, s.Err())
		}
	})
}

func TestCancelledProbeLeavesSessionAlive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, raw := newPipe()
		s := New(local, testConfig)
		defer s.Close()
		nextPing(t, raw)
		ctx, cancel := context.WithCancel(context.Background())
		result := make(chan error, 1)
		go func() { result <- s.Probe(ctx, time.Second) }()
		ping := nextPing(t, raw)
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		pong(t, raw, ping.data)
		if s.Err() != nil {
			t.Fatalf("cancellation failed shared session: %v", s.Err())
		}
	})
}

func TestProbeSurvivesHeartbeatReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, raw := newPipe()
		cfg := testConfig
		cfg.KeepAlive = time.Second
		s := New(local, cfg)
		defer s.Close()
		initial := nextPing(t, raw)
		pong(t, raw, initial.data)
		result := make(chan error, 1)
		go func() { result <- s.Probe(context.Background(), 3*time.Second) }()
		probe := nextPing(t, raw)
		time.Sleep(time.Second)
		heartbeat := nextPing(t, raw)
		pong(t, raw, probe.data)
		select {
		case err := <-result:
			t.Fatalf("replaced ping completed probe: %v", err)
		default:
		}
		time.Sleep(10 * time.Millisecond)
		pong(t, raw, heartbeat.data)
		if err := <-result; err != nil {
			t.Fatalf("heartbeat failed shared probe: %v", err)
		}
	})
}

func TestMeasureSamplesWithoutFailing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, raw := newPipe()
		s := New(local, testConfig)
		defer s.Close()
		first := nextPing(t, raw)
		// An outstanding ping younger than stale is left to answer.
		s.Measure(time.Second)
		time.Sleep(30 * time.Millisecond)
		pong(t, raw, first.data)
		if sample, n := s.RTTSample(); sample != 30*time.Millisecond || n != 1 {
			t.Fatalf("sample %v, count %d", sample, n)
		}
		s.Measure(time.Second)
		second := nextPing(t, raw)
		// One unanswered past stale is replaced, and the session lives on.
		time.Sleep(2 * time.Second)
		s.Measure(time.Second)
		third := nextPing(t, raw)
		pong(t, raw, second.data)
		// Its late answer still counts, timed from its own send.
		if sample, n := s.RTTSample(); sample != 2*time.Second || n != 2 {
			t.Fatalf("replaced ping: sample %v, count %d", sample, n)
		}
		time.Sleep(50 * time.Millisecond)
		pong(t, raw, third.data)
		if sample, n := s.RTTSample(); sample != 50*time.Millisecond || n != 3 || s.Err() != nil {
			t.Fatalf("sample %v, count %d, err %v", sample, n, s.Err())
		}
	})
}
