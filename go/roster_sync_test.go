package keywire

import (
	"errors"
	"io"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/Bowl42/keywire/go/internal/mux"
	"github.com/Bowl42/keywire/go/internal/roster"
)

// syncNetworks makes three Networks whose rosters admit all three, each
// Config first given to mods.
func syncNetworks(t *testing.T, mods ...func(*Config)) []*Network {
	t.Helper()
	keys := make([]Keypair, 3)
	base := networkRoster(t, testNetwork)
	for i := range keys {
		keys[i], _ = GenerateKeypair()
		admitKey(t, base, keys[i].Public)
	}
	networks := make([]*Network, len(keys))
	for i, key := range keys {
		r := networkRoster(t, testNetwork)
		if _, err := r.Apply(base.Records()); err != nil {
			t.Fatal(err)
		}
		cfg := Config{App: testApp, Network: testNetwork, Keypair: key, Roster: r, Limits: DefaultLimits()}
		for _, mod := range mods {
			mod(&cfg)
		}
		n, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		networks[i] = n
	}
	return networks
}

func syncLink(t *testing.T, a, b *Network) (*Conn, *Conn) {
	t.Helper()
	path, acceptedPath, result := responderPath(t, b.cfg)
	hs, err := dialHandshake(testCtx(t), path, testApp, a.cfg.Network, a.cfg.Keypair, b.cfg.Keypair.Public, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := <-result
	if got.err != nil {
		t.Fatal(got.err)
	}
	remote := b.track(newConn(acceptedPath, got.hs, got.peer, false, b.cfg.Limits, b.cfg.Roster), true)
	role, name, _ := a.cfg.Roster.Admit(b.cfg.Keypair.Public)
	local := a.track(newConn(path, hs, Peer{Key: b.cfg.Keypair.Public, Role: role, Name: name}, true, a.cfg.Limits, a.cfg.Roster), false)
	return local, remote
}

func waitRoster(t *testing.T, condition func() bool) {
	t.Helper()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	ctx := testCtx(t)
	for !condition() {
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatal("rosters did not converge")
		}
	}
}

func TestRosterSyncRing(t *testing.T) {
	// Parallel: it spends its time waiting out timers.
	t.Parallel()
	n := syncNetworks(t)
	syncLink(t, n[0], n[1])
	syncLink(t, n[1], n[2])
	syncLink(t, n[2], n[0])
	admitKey(t, n[0].cfg.Roster, Key{17})
	grantTest(t, n[0].cfg.Roster, testSigner, Grant{Kind: GrantNetwork, Name: "Taylor Example"})
	waitRoster(t, func() bool {
		return reflect.DeepEqual(n[0].cfg.Roster.Records(), n[1].cfg.Roster.Records()) &&
			reflect.DeepEqual(n[0].cfg.Roster.Records(), n[2].cfg.Roster.Records())
	})
	for _, network := range n {
		if name, ok := network.cfg.Roster.NetworkName(); !ok || name != "Taylor Example" {
			t.Fatalf("synced name %q, %v", name, ok)
		}
	}
}

func TestRosterSyncMemberCouriersRevocation(t *testing.T) {
	// Parallel: it spends its time waiting out timers.
	t.Parallel()
	n := syncNetworks(t)
	for _, node := range n {
		admitKey(t, node.cfg.Roster, Key{18})
	}
	syncLink(t, n[1], n[0])
	syncLink(t, n[1], n[2])
	grantTest(t, n[0].cfg.Roster, testSigner, Grant{Kind: GrantRevoke, Noise: Key{18}})
	waitRoster(t, func() bool {
		_, _, ok := n[2].cfg.Roster.Admit(Key{18})
		return !ok
	})
}

func rawSyncPair(t *testing.T) (*Conn, *Conn, *rosterSync) {
	t.Helper()
	a, b := net.Pipe()
	local, remote := connPaths(t, testCtx(t), newFramedStream(a), newFramedStream(b))
	s := newRosterSync(networkRoster(t, testNetwork))
	remote.registerService(1, s.serve)
	return local, remote, s
}

func requireReset(t *testing.T, st *mux.Stream) {
	t.Helper()
	done := make(chan error, 1)
	go func() { _, err := io.Copy(io.Discard, st); done <- err }()
	select {
	case err := <-done:
		var reset *ResetError
		if !errors.As(err, &reset) || !reset.Remote {
			t.Fatalf("expected remote reset, got %v", err)
		}
	case <-testCtx(t).Done():
		t.Fatal("stream was not reset")
	}
}

func TestRosterSyncTimeout(t *testing.T) {
	c, _, s := rawSyncPair(t)
	s.timeout = 30 * time.Millisecond
	st, err := c.openServiceStream(testCtx(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	requireReset(t, st)
}

func TestRosterSyncConcurrency(t *testing.T) {
	c, _, s := rawSyncPair(t)
	for range 2 {
		if _, err := c.openServiceStream(testCtx(t), 1); err != nil {
			t.Fatal(err)
		}
	}
	waitRoster(t, func() bool { return len(s.slots) == 2 })
	st, err := c.openServiceStream(testCtx(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	requireReset(t, st)
}

func TestRosterSyncInitiatorSkipsThirdExchange(t *testing.T) {
	c, remote, _ := rawSyncPair(t)
	c.sync = newRosterSync(networkRoster(t, testNetwork))
	c.registerService(1, c.sync.serve)
	for range 2 {
		if _, err := remote.openServiceStream(testCtx(t), 1); err != nil {
			t.Fatal(err)
		}
	}
	waitRoster(t, func() bool { return len(c.sync.slots) == 2 })
	c.sync.initiate(c)
	st, err := c.OpenStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if st.st.ID() != 1 {
		t.Fatal("initiator opened a third exchange")
	}
}

func TestRosterSyncRevokedStream(t *testing.T) {
	n := syncNetworks(t)
	c, remote := syncLink(t, n[0], n[1])
	st, err := c.openServiceStream(testCtx(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	grantTest(t, n[1].cfg.Roster, testSigner, Grant{Kind: GrantRevoke, Noise: n[0].cfg.Keypair.Public})
	for _, conn := range []*Conn{c, remote} {
		select {
		case <-conn.Done():
		case <-testCtx(t).Done():
			t.Fatal("revoked connection stayed open")
		}
	}
	if _, err := st.Read(make([]byte, 1)); err == nil {
		t.Fatal("revoked stream stayed open")
	}
}

func TestRosterSyncMixedV1V2(t *testing.T) {
	n := syncNetworks(t)
	// Add a second owner so genesis can be retired with a v2 record.
	ownerB := NewSigner([32]byte{9})
	noiseB, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	grantTest(t, n[0].cfg.Roster, testSigner, Grant{
		Kind:    GrantOwnerAdd,
		Signing: ownerB.Public(),
		Noise:   noiseB.Public,
		Name:    "owner-b",
	})
	if err := n[0].cfg.Roster.RemoveOwner(ownerB, testSigner.Public()); err != nil {
		t.Fatal(err)
	}

	// Verify v1 summaries, differing records, and guest revocations exclude v2 envelopes.
	v2Rev := n[0].cfg.Roster.revocations(true)
	v1Rev := n[0].cfg.Roster.revocations(false)
	var hasV2 bool
	for _, r := range v2Rev {
		if r[0] == roster.Version2 {
			hasV2 = true
		}
	}
	if !hasV2 {
		t.Fatal("expected v2 GENESIS_RETIRE in revocations(true)")
	}
	for _, r := range v1Rev {
		if r[0] == roster.Version2 {
			t.Fatal("revocations(false) leaked a v2 record")
		}
	}

	// Simulate a v1 peer (v2 = false) syncing with n[0]: it receives all v1 records
	// (including owner-b's owner-add and re-signed member records) and zero v2 records.
	c, remote := syncLink(t, n[0], n[1])
	c.sync.v2 = false
	remote.sync.v2 = false
	c.sync.initiate(c)
	waitFor(t, "v1 peer did not receive owner-b", func() bool {
		return len(n[1].cfg.Roster.Owners()) == 2
	})
	for _, env := range n[1].cfg.Roster.Records() {
		if env[0] == roster.Version2 {
			t.Fatal("v1 peer received a v2 record")
		}
	}
	// A follow-up exchange must complete cleanly without modifying either side
	// (no stream reset and no infinite resync loop).
	before0 := n[0].cfg.Roster.Records()
	before1 := n[1].cfg.Roster.Records()
	c.sync.initiate(c)
	// Confirm both rosters are unchanged after the second exchange.
	if !reflect.DeepEqual(n[0].cfg.Roster.Records(), before0) {
		t.Fatal("v2 peer changed on second mixed-version sync")
	}
	if !reflect.DeepEqual(n[1].cfg.Roster.Records(), before1) {
		t.Fatal("v1 peer changed on second mixed-version sync")
	}
}
