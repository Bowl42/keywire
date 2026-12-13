package keywire

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Bowl42/keywire/go/internal/mux"
	"github.com/Bowl42/keywire/go/internal/wirepb"
)

// answeringRelay is a relay session that answers every forward request with
// whatever status says, and counts the requests.
func answeringRelay(t *testing.T, url string, asked *atomic.Int32, status func() wirepb.ForwardStatus) *Conn {
	t.Helper()
	a, b := make(chan latencyRecord, 16), make(chan latencyRecord, 16)
	closed, once := make(chan struct{}), &sync.Once{}
	local := &latencyRecords{in: a, out: b, closed: closed, once: once}
	remote := &latencyRecords{in: b, out: a, closed: closed, once: once, delay: time.Millisecond}
	cfg := mux.Config{MaxStreams: 256, AcceptBacklog: 32, KeepAlive: 15 * time.Second, Timeout: 45 * time.Second, StallTimeout: 30 * time.Second, ServiceTimeout: serviceTimeout}
	c := &Conn{tracked: make(chan struct{}), via: url, relay: true, dialer: true}
	cfg.Dialer = true
	c.sess = mux.New(local, cfg)
	cfg.Dialer = false
	// A service handler runs on the read loop, which also delivers the
	// request body: like the real relay, answer from a goroutine of its own.
	cfg.Services[2] = func(st *mux.Stream) {
		go func() {
			var node [16]byte
			_, _ = io.ReadFull(st, node[:])
			asked.Add(1)
			st.ReplyAndClose(byte(status()))
		}()
	}
	other := mux.New(remote, cfg)
	t.Cleanup(func() { c.sess.Close(); other.Close() })
	return c
}

type answerFixture struct {
	n        *Network
	key      Key
	asked    atomic.Int32
	answer   atomic.Int32
	cur, alt *Conn
	altWire  *latencyRecords
}

// newAnswerFixture is a managed owner with two measured relayed paths to its
// peer, neither dialed by it, so that a probe of a third relay passes the
// local limits and reaches that relay. It runs inside a synctest bubble.
func newAnswerFixture(t *testing.T) *answerFixture {
	t.Helper()
	x := &answerFixture{}
	d := newForwardDevice(t)
	r := d.net.cfg.Roster
	x.key = Key{4}
	for i, k := range []Key{d.kp.Public, x.key} {
		b := byte(4 + i)
		grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: NewSigner([32]byte{b}).Public(), Noise: k, Node: NodeID{b}, Name: "Owner"})
	}
	n, err := New(Config{App: testApp, Network: testNetwork, Keypair: d.kp, Roster: r, Passive: true,
		PathRTT: PathRTT{Managed: true, Alternates: 1},
		Relays:  func() []string { return []string{probeA, probeB, probeC} },
		relayDial: func(ctx context.Context, url string) (*Conn, error) {
			if url != probeC {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return answeringRelay(t, url, &x.asked, func() wirepb.ForwardStatus { return wirepb.ForwardStatus(x.answer.Load()) }), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	n.pathUsed(x.key)
	x.n = n
	path := func(site string, id byte) (*Conn, *latencyRecords) {
		peer := n.cfg.Roster.peer(x.key)
		peer.Relayed, peer.Forwarded = true, true
		c, wire := latencyConn(t, n, peer, time.Millisecond, site)
		c.id, c.hash, c.features, c.dialer = uint64(id), []byte{id}, featureAlternates|featureManaged, false
		return n.track(c, true), wire
	}
	x.cur, _ = path(probeA, 1)
	// Tracking a second path probes the first at once. Apart from the
	// first's own pings, that probe is answered; beside one it can replace
	// the reply to the other, which then counts as a loss.
	time.Sleep(time.Second)
	synctest.Wait()
	x.alt, x.altWire = path(probeB, 2)
	if n.primary(x.key) != x.cur {
		t.Fatal("expected the first path to be primary")
	}
	return x
}

type pathCounters struct {
	missed, samples uint64
	current         bool
}

func (x *answerFixture) counters(t *testing.T) map[uint64]pathCounters {
	t.Helper()
	out := map[uint64]pathCounters{}
	for _, p := range x.n.RelayCandidates(x.key) {
		out[p.ID] = pathCounters{p.Missed, p.Samples, p.Current}
	}
	if len(out) != 2 {
		t.Fatalf("candidates %+v", out)
	}
	return out
}

// choice is what a lease or a promotion would have changed.
type choice struct {
	chosen             *Conn
	lease, guardUntil  time.Time
	primary            *Conn
	rival              *Conn
	testingRelayActive bool
}

func (x *answerFixture) choice() choice {
	x.n.mu.Lock()
	defer x.n.mu.Unlock()
	p := x.n.paths[x.key]
	return choice{p.chosen, p.lease, p.guardUntil, x.n.primaryLocked(x.key), p.rival, p.testingRelay}
}

// A relay's answer to a probe, busy, not admitted, refused or unreachable,
// is a rejection and not a lost heartbeat: it leaves every path's Missed
// count alone and grants no lease. A heartbeat that goes unanswered on a
// candidate is a loss and does count.
func TestManagedProbeAnswersAreNotLoss(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status wirepb.ForwardStatus
		want   error
	}{
		{"busy", wirepb.ForwardStatus_FORWARD_STATUS_BUSY, ErrBusy},
		{"not admitted", wirepb.ForwardStatus_FORWARD_STATUS_NOT_ADMITTED, ErrNotAdmitted},
		{"refused", wirepb.ForwardStatus_FORWARD_STATUS_REFUSED, ErrRefused},
		{"unreachable", wirepb.ForwardStatus_FORWARD_STATUS_UNREACHABLE, ErrUnreachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				x := newAnswerFixture(t)
				x.answer.Store(int32(tc.status))
				time.Sleep(6 * time.Second)
				synctest.Wait()
				before, held := x.counters(t), x.choice()
				started := time.Now()
				for i := range 3 {
					err := x.n.ProbeRelay(t.Context(), x.key, probeC)
					if !errors.Is(err, tc.want) {
						t.Fatalf("probe %d at +%v: %v, want %v (relay asked %d times)", i, time.Since(started), err, tc.want, x.asked.Load())
					}
					time.Sleep(5 * time.Second)
					synctest.Wait()
				}
				if got := x.asked.Load(); got != 3 {
					t.Fatalf("the relay answered %d requests, want 3", got)
				}
				after := x.counters(t)
				for id, was := range before {
					if after[id].missed != was.missed || after[id].current != was.current {
						t.Fatalf("path %d: %+v, before %+v", id, after[id], was)
					}
					if after[id].samples <= was.samples {
						t.Fatalf("path %d stopped sampling: %+v, before %+v", id, after[id], was)
					}
				}
				if x.choice() != held || !held.lease.IsZero() {
					t.Fatalf("the probe changed the choice or granted a lease: %+v, before %+v", x.choice(), held)
				}
			})
		})
	}

	t.Run("not admitted before any dial", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			x := newAnswerFixture(t)
			before, held := x.counters(t), x.choice()
			if err := x.n.ProbeRelay(t.Context(), x.key, "wss://listed-nowhere.invalid/"); !errors.Is(err, ErrNotAdmitted) {
				t.Fatalf("probe: %v", err)
			}
			time.Sleep(10 * time.Second)
			synctest.Wait()
			if x.asked.Load() != 0 || x.counters(t)[1].missed != before[1].missed || x.choice() != held {
				t.Fatal("a probe that never dialed changed a path")
			}
		})
	})

	t.Run("a heartbeat timeout is a loss", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			x := newAnswerFixture(t)
			time.Sleep(6 * time.Second)
			synctest.Wait()
			if got := x.counters(t); got[1].missed != 0 || got[2].missed != 0 {
				t.Fatalf("misses before the loss: %+v", got)
			}
			// The candidate's replies stop; its pings go unanswered. A path
			// silent for more than 6 s is no longer listed, so what the
			// counter shows is read as it goes, between the first heartbeat
			// that times out and that silence.
			x.altWire.drop.Store(true)
			seen := uint64(0)
			for range 240 {
				time.Sleep(50 * time.Millisecond)
				synctest.Wait()
				for _, p := range x.n.RelayCandidates(x.key) {
					if p.ID == 1 && p.Missed != 0 {
						t.Fatalf("a path that kept answering missed %d heartbeats", p.Missed)
					}
					if p.ID == 2 {
						seen = max(seen, p.Missed)
					}
				}
			}
			if seen == 0 {
				t.Fatal("the counter never showed the path's missed heartbeat")
			}
			if missed, _, _ := x.alt.sess.PathCounters(); missed < 2 {
				t.Fatalf("the session missed %d heartbeats", missed)
			}
		})
	})
}
