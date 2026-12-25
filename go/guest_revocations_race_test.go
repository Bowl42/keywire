package keywire

import (
	"errors"
	"sync"
	"testing"
)

func TestGuestRevocationMissingRecordsFailClosed(t *testing.T) {
	f := newRevFixture(t)
	g := newGuestNet(t, 30)
	a, b := g.device(t, 31), g.device(t, 32)
	cb := f.mustDial(b)
	revoke := g.revoke(t, a.cfg.Keypair.Public)
	g.sync(t, b.cfg.Roster)
	f.waitStored(g.id, "the revoke was not saved", func(r [][]byte) bool { return holds(r, revoke) })
	// Evicted: no connection holds the guest roster; then its records are
	// lost from the store.
	_ = cb.Close()
	f.waitEvicted(g.id)
	if err := f.store.inner.Delete(g.id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.dial(a); err == nil {
		t.Fatal("a revoked guest got in once its Network's records were lost")
	}
	if _, err := f.dial(b); err == nil {
		t.Fatal("a guest got in though its Network's records were lost")
	}
	f.hook.mu.Lock()
	defer f.hook.mu.Unlock()
	if len(f.hook.calls) == 0 || f.hook.calls[0].code != "load" || !errors.Is(f.hook.calls[0].err, ErrGuestRosterMissing) {
		t.Fatalf("reported %+v", f.hook.calls)
	}
}

// waitEvicted waits until no one holds id's guest roster in memory.
func (f *revFixture) waitEvicted(id NetworkID) {
	f.t.Helper()
	waitFor(f.t, "the guest roster stayed held", func() bool {
		gr := f.node.cfg.guestRosters
		gr.mu.Lock()
		e := gr.networks[id]
		gr.mu.Unlock()
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.state == nil && e.users == 0
	})
}

// An invite-only handshake judged while its Network was untracked, and
// tracked as a connection only after another guest tracked that Network
// and pushed its revoke, is judged again then.
func TestGuestRevocationUntrackedHandshakeRejudged(t *testing.T) {
	g := newGuestNet(t, 30)
	a, b := g.device(t, 31), g.device(t, 32)
	entered, release := make(chan struct{}), make(chan struct{})
	var gate sync.Once
	f := newRevFixture(t, func(c *Config) {
		c.guestAdmitted = func(k Key) {
			if k == a.cfg.Keypair.Public {
				gate.Do(func() { close(entered); <-release })
			}
		}
	})
	dialed := make(chan *Conn, 1)
	go func() {
		c, err := a.DialGuest(testCtx(t), f.url, f.cfg.Network, f.cfg.Keypair.Public, nil)
		if err != nil {
			t.Error(err)
		}
		dialed <- c
	}()
	<-entered
	revoke := g.revoke(t, a.cfg.Keypair.Public)
	g.sync(t, b.cfg.Roster)
	f.mustDial(b)
	f.waitStored(g.id, "the revoke was not saved", func(r [][]byte) bool { return holds(r, revoke) })
	close(release)
	c := <-dialed
	if c == nil {
		t.FailNow()
	}
	waitClosed(t, c, "a handshake judged before its Network's revoke stayed connected")
}

// A connection that closes while its push is between receiving a batch
// and merging it leaves no guest roster held.
func TestGuestRevocationPushHoldsItsOwn(t *testing.T) {
	g := newGuestNet(t, 30)
	a, b := g.device(t, 31), g.device(t, 32)
	received, release := make(chan struct{}), make(chan struct{})
	var gate sync.Once
	f := newRevFixture(t, func(c *Config) {
		c.revocationReceived = func() { gate.Do(func() { close(received); <-release }) }
	})
	defer swapPushing(false)()
	f.mustDial(a)
	cb := f.mustDial(b)
	// A dial may return before the Node has its connection.
	waitFor(t, "not connected", func() bool { return len(liveConns(f.node)) == 2 })
	revoke := g.revoke(t, guestKey(50).Public)
	go func() { _ = rawPush(t, cb, revocationFrame(t, g.base.revocations(true)...)) }()
	<-received
	// Every connection of the Network closes before the batch is merged.
	for _, c := range liveConns(f.node) {
		_ = c.Close()
	}
	waitFor(t, "the guests stayed connected", func() bool { return len(liveConns(f.node)) == 0 })
	// The connections' own holds are let go: only the push's may remain.
	waitFor(t, "the connections held the guest roster", func() bool {
		gr := f.node.cfg.guestRosters
		gr.mu.Lock()
		e := gr.networks[g.id]
		gr.mu.Unlock()
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.users <= 1
	})
	close(release)
	f.waitStored(g.id, "the batch did not take effect", func(r [][]byte) bool { return holds(r, revoke) })
	f.waitEvicted(g.id)
}

// A push whose Network is forgotten, and tracked again by another guest,
// before it holds its guest roster is refused: it never merges into the
// guest roster that replaced its own.
func TestGuestRevocationPushAfterForgetAndRetrack(t *testing.T) {
	g := newGuestNet(t, 30)
	a, c := g.device(t, 31), g.device(t, 33)
	started, resume := make(chan struct{}), make(chan struct{})
	forgotten, closing := make(chan struct{}), make(chan struct{})
	var startGate, forgetGate sync.Once
	f := newRevFixture(t, func(cfg *Config) {
		cfg.revocationStarted = func() { startGate.Do(func() { close(started); <-resume }) }
		cfg.forgetting = func() { forgetGate.Do(func() { close(forgotten); <-closing }) }
	})
	defer swapPushing(false)()
	ca := f.mustDial(a)
	waitFor(t, "not tracked", func() bool { return len(f.node.GuestNetworks()) == 1 })
	revoke := g.revoke(t, guestKey(50).Public)
	pushed := make(chan error, 1)
	go func() { pushed <- rawPush(t, ca, revocationFrame(t, g.base.revocations(true)...)) }()
	<-started
	// Forget drops the Network, but has not yet closed a's connection.
	forgot := make(chan error, 1)
	go func() { forgot <- f.node.ForgetGuestNetwork(g.id) }()
	<-forgotten
	// Another guest tracks the Network again, from none.
	f.mustDial(c)
	waitFor(t, "not tracked again", func() bool { return len(f.node.GuestNetworks()) == 1 })
	close(resume)
	requirePushRefused(t, <-pushed)
	close(closing)
	if err := <-forgot; err != nil {
		t.Fatal(err)
	}
	if records, tracked := f.store.records(t, g.id); !tracked || len(records) != 0 || holds(records, revoke) {
		t.Fatalf("the replacing guest roster changed: tracked %v, %d records", tracked, len(records))
	}
}

// liveConns returns n's live connections.
func liveConns(n *Network) []*Conn {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []*Conn
	for c := range n.conns {
		select {
		case <-c.Done():
		default:
			out = append(out, c)
		}
	}
	return out
}
