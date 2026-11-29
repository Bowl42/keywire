package peers

import (
	"testing"
	"time"
)

func TestBackoffAndJitter(t *testing.T) {
	for _, random := range []float64{0, 0.5, 1} {
		now := time.Unix(1000, 0)
		s := New(Key{}, func() time.Time { return now }, func() float64 { return random })
		key := Key{1}
		s.Update([]Owner{{Key: key, Endpoints: []string{"ws://node.test/ws"}}})
		for i := range 12 {
			rounds, _ := s.Due()
			if len(rounds) != 1 {
				t.Fatalf("round %d: %d attempts", i, len(rounds))
			}
			if again, _ := s.Due(); len(again) != 0 {
				t.Fatal("overlapping round")
			}
			s.Complete(key, false)
			want := min(2*time.Second*time.Duration(1<<i), 5*time.Minute)
			if s.states[key].delay != want {
				t.Fatalf("backoff = %v, want %v", s.states[key].delay, want)
			}
			rounds, next := s.Due()
			delay := next.Sub(now)
			if len(rounds) != 0 || delay < want*8/10 || delay > want*12/10 {
				t.Fatalf("jitter = %v for %v", delay, want)
			}
			now = next
		}
	}
}

func TestSelectionResetAndRoundOrder(t *testing.T) {
	now := time.Unix(1000, 0)
	s := New(Key{1}, func() time.Time { return now }, func() float64 { return 0.5 })
	owners := []Owner{
		{Key: Key{1}, Endpoints: []string{"ws://self.test/ws"}},
		{Key: Key{2}, Endpoints: []string{"ws://live.test/ws"}, Live: true},
		{Key: Key{3}},
		{Key: Key{4}, Endpoints: []string{"https://ignored.test", "ws://first.test/ws", "file:///ignored", "wss://second.test/ws", "ws://third.test/ws"}},
	}
	s.Update(owners)
	rounds, next := s.Due()
	if len(rounds) != 1 || rounds[0].Key != (Key{4}) || !next.IsZero() {
		t.Fatalf("selection: %v, %v", rounds, next)
	}
	r := &rounds[0]
	if endpoint, ok := r.Next(false); !ok || endpoint != "ws://first.test/ws" {
		t.Fatalf("first: %q %v", endpoint, ok)
	}
	if endpoint, ok := r.Next(false); !ok || endpoint != "wss://second.test/ws" {
		t.Fatalf("second: %q %v", endpoint, ok)
	}
	if _, ok := r.Next(true); ok {
		t.Fatal("continued after success")
	}
	s.Complete(Key{4}, false)
	s.ResetAll()
	rounds, _ = s.Due()
	if len(rounds) != 1 {
		t.Fatal("roster reset did not make peer due")
	}
	s.ResetAll()
	if again, _ := s.Due(); len(again) != 0 {
		t.Fatal("reset overlapped in-flight round")
	}
	s.Complete(Key{4}, false)
	_, next = s.Due()
	if next.Sub(now) != 2*time.Second {
		t.Fatal("reset did not clear exponential backoff")
	}
}

func TestOwnerLimitAcrossRosterChanges(t *testing.T) {
	s := New(Key{}, time.Now, func() float64 { return 0.5 })
	var owners []Owner
	for i := range 40 {
		owners = append(owners, Owner{Key: Key{byte(i + 1)}, Endpoints: []string{"ws://node.test/ws"}})
	}
	s.Update(owners)
	rounds, _ := s.Due()
	if len(rounds) != MaxOwners {
		t.Fatalf("rounds = %d", len(rounds))
	}
	s.Update(owners[8:])
	if more, _ := s.Due(); len(more) != 0 || len(s.states) > MaxOwners {
		t.Fatal("roster churn exceeded limit")
	}
	for _, r := range rounds {
		s.Complete(r.Key, false)
	}
	s.Update(owners[8:])
	if len(s.states) != MaxOwners {
		t.Fatal("unused slots were not reclaimed")
	}
}

func TestConnectionCloseBackoff(t *testing.T) {
	now := time.Unix(1000, 0)
	s := New(Key{}, func() time.Time { return now }, func() float64 { return 0.5 })
	key := Key{1}
	owners := []Owner{{Key: key, Endpoints: []string{"ws://node.test/ws"}}}
	connect := func() {
		t.Helper()
		owners[0].Live = false
		s.Update(owners)
		if rounds, _ := s.Due(); len(rounds) != 1 {
			t.Fatal("peer not dialed")
		}
		s.Complete(key, true)
		owners[0].Live = true
		s.Update(owners)
		if rounds, next := s.Due(); len(rounds) != 0 || !next.IsZero() {
			t.Fatal("live peer scheduled")
		}
	}
	// Connections dropped soon after they open back off instead of looping.
	for i, want := range []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second} {
		connect()
		now = now.Add(time.Second)
		s.Closed(key)
		owners[0].Live = false
		s.Update(owners)
		rounds, next := s.Due()
		if len(rounds) != 0 || next.Sub(now) != want {
			t.Fatalf("close %d: retry in %v, want %v", i, next.Sub(now), want)
		}
		now = next
	}
	// A stable connection's close retries at once with a fresh backoff.
	connect()
	now = now.Add(stableAfter)
	s.Closed(key)
	owners[0].Live = false
	s.Update(owners)
	if rounds, _ := s.Due(); len(rounds) != 1 {
		t.Fatal("stable connection close did not retry immediately")
	}
	s.Complete(key, false)
	if _, next := s.Due(); next.Sub(now) != 2*time.Second {
		t.Fatal("stable close did not reset backoff")
	}
}

func TestIndirectPeerIsSoonOfferedABetterPath(t *testing.T) {
	now := time.Unix(1000, 0)
	s := New(Key{}, func() time.Time { return now }, func() float64 { return 0.5 })
	key := Key{1}
	s.Update([]Owner{{Key: key}})
	if rounds, _ := s.Due(); len(rounds) != 0 {
		t.Fatal("dialed a peer with no way to it")
	}
	s.Update([]Owner{{Key: key, Indirect: true}})
	rounds, next := s.Due()
	if len(rounds) != 0 || next.Sub(now) != firstUpgrade {
		t.Fatalf("first upgrade at %v", next.Sub(now))
	}
	now = next
	if rounds, _ = s.Due(); len(rounds) != 1 {
		t.Fatal("no round to upgrade the indirect path")
	}
	s.Complete(key, false)
	if _, next = s.Due(); next.Sub(now) != upgradeEvery {
		t.Fatalf("next upgrade at %v", next.Sub(now))
	}
}
