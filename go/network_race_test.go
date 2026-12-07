package keywire

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type fakeConn struct {
	name   string
	closed atomic.Bool
}

func (f *fakeConn) Close() error { f.closed.Store(true); return nil }

type fakePath struct {
	indirect bool
	after    time.Duration
	conn     *fakeConn
	// late finishes its dial even once cancelled, as a handshake past its
	// last message does.
	late    bool
	started atomic.Int64
}

func (p *fakePath) candidate(start time.Time) candidateOf[*fakeConn] {
	return candidateOf[*fakeConn]{indirect: p.indirect, dial: func(ctx context.Context) (*fakeConn, error) {
		p.started.Store(int64(time.Since(start)))
		if p.late {
			time.Sleep(p.after)
		} else {
			select {
			case <-time.After(p.after):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if p.conn == nil {
			return nil, errors.New("synthetic refusal")
		}
		return p.conn, nil
	}}
}

func runRace(t *testing.T, paths ...*fakePath) (*fakeConn, time.Duration, error) {
	t.Helper()
	start := time.Now()
	var candidates []candidateOf[*fakeConn]
	for _, p := range paths {
		p.started.Store(-1)
		candidates = append(candidates, p.candidate(start))
	}
	c, err := race(context.Background(), candidates)
	return c, time.Since(start), err
}

func TestRacePrefersDirectPaths(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lan := &fakePath{after: 200 * time.Millisecond, conn: &fakeConn{name: "lan"}}
		slow := &fakePath{after: 300 * time.Millisecond, conn: &fakeConn{name: "slow"}}
		relay := &fakePath{indirect: true, conn: &fakeConn{name: "relay"}}
		c, took, err := runRace(t, lan, slow, relay)
		if err != nil || c != lan.conn || took != 200*time.Millisecond {
			t.Fatalf("race = %v after %v, %v", c, took, err)
		}
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		if relay.started.Load() != -1 {
			t.Fatal("relay tried although a direct path answered within the head start")
		}
		if lan.conn.closed.Load() {
			t.Fatal("winner closed")
		}
	})
}

func TestRaceTurnsToRelaysAfterTheHeadStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Another network's private address: nothing answers.
		silent := &fakePath{after: time.Hour}
		relay := &fakePath{indirect: true, after: 100 * time.Millisecond, conn: &fakeConn{name: "relay"}}
		c, took, err := runRace(t, silent, relay)
		if err != nil || c != relay.conn {
			t.Fatalf("race = %v, %v", c, err)
		}
		if took != raceHeadStart+100*time.Millisecond || time.Duration(relay.started.Load()) != raceHeadStart {
			t.Fatalf("relay started at %v, won at %v", time.Duration(relay.started.Load()), took)
		}
	})
}

func TestRaceTurnsToRelaysAsSoonAsDirectPathsFail(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		refused := &fakePath{after: 10 * time.Millisecond}
		relay := &fakePath{indirect: true, conn: &fakeConn{name: "relay"}}
		c, took, err := runRace(t, refused, relay)
		if err != nil || c != relay.conn || took != 10*time.Millisecond {
			t.Fatalf("race = %v after %v, %v", c, took, err)
		}
	})
}

func TestRaceBoundsEveryAttemptAndReportsFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		silent := &fakePath{after: time.Hour}
		stuckRelay := &fakePath{indirect: true, after: time.Hour}
		_, took, err := runRace(t, silent, stuckRelay)
		if err == nil || took != raceHeadStart+indirectAttempt {
			t.Fatalf("race failed after %v: %v", took, err)
		}
	})
}

func TestRaceLeavesWinnersAfterTheFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first := &fakePath{after: 100 * time.Millisecond, conn: &fakeConn{name: "first"}}
		second := &fakePath{after: 200 * time.Millisecond, late: true, conn: &fakeConn{name: "second"}}
		c, _, err := runRace(t, first, second)
		if err != nil || c != first.conn {
			t.Fatalf("race = %v, %v", c, err)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if c.closed.Load() || second.conn.closed.Load() {
			t.Fatalf("first closed %v, second closed %v", c.closed.Load(), second.conn.closed.Load())
		}
	})
}

func TestRaceBoundsConcurrentAttemptsAndCancelsQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var active, peak, calls atomic.Int32
		ctx, cancel := context.WithCancel(t.Context())
		paths := make([]candidateOf[*fakeConn], 20)
		for i := range paths {
			paths[i] = candidateOf[*fakeConn]{indirect: true, relay: true, dial: func(ctx context.Context) (*fakeConn, error) {
				calls.Add(1)
				count := active.Add(1)
				for old := peak.Load(); count > old && !peak.CompareAndSwap(old, count); old = peak.Load() {
				}
				defer active.Add(-1)
				<-ctx.Done()
				return nil, ctx.Err()
			}}
		}
		done := make(chan error, 1)
		go func() { _, err := race(ctx, paths); done <- err }()
		synctest.Wait()
		if peak.Load() != 4 {
			t.Fatalf("concurrent attempts: %d", peak.Load())
		}
		cancel()
		synctest.Wait()
		if err := <-done; err == nil {
			t.Fatal("cancelled race succeeded")
		}
		if calls.Load() != 4 {
			t.Fatalf("queued attempts ran after cancellation: %d", calls.Load())
		}
	})
}

func TestHangingDirectPathsDoNotQueueIndirectPaths(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		paths := make([]candidateOf[*fakeConn], 8)
		for i := range paths {
			paths[i] = candidateOf[*fakeConn]{dial: func(ctx context.Context) (*fakeConn, error) { <-ctx.Done(); return nil, ctx.Err() }}
		}
		want := &fakeConn{name: "relay"}
		paths = append(paths, candidateOf[*fakeConn]{indirect: true, relay: true, dial: func(context.Context) (*fakeConn, error) { return want, nil }})
		before := time.Now()
		got, err := race(t.Context(), paths)
		if err != nil || got != want || time.Since(before) != raceHeadStart {
			t.Fatalf("indirect delayed: %v %v %v", got, err, time.Since(before))
		}
	})
}

func TestRaceLoserKeepsPlainCancellationCause(t *testing.T) {
	for _, observing := range []bool{false, true} {
		started := make(chan struct{})
		finished := make(chan struct{})
		var cause error
		var reportedRace bool
		winner := &fakeConn{name: "winner"}
		got, err := racePaths(context.Background(), []candidateOf[*fakeConn]{
			{dial: func(ctx context.Context) (*fakeConn, error) {
				close(started)
				<-ctx.Done()
				cause = context.Cause(ctx)
				reportedRace = lostObservedRace(ctx)
				close(finished)
				return nil, ctx.Err()
			}},
			{dial: func(context.Context) (*fakeConn, error) { <-started; return winner, nil }},
		}, observing)
		<-finished
		if got != winner || err != nil {
			t.Fatalf("race: %v, %v", got, err)
		}
		if cause != context.Canceled {
			t.Fatalf("observing=%v: loser cause %v, want context.Canceled", observing, cause)
		}
		if reportedRace != observing {
			t.Fatalf("observing=%v: race reporting flag %v", observing, reportedRace)
		}
	}
}
