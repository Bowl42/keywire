package nodekit

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

const testApp = "nodekit.test"

func testCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestOpenStartsANetworkOnceAndReopensIt(t *testing.T) {
	dir := t.TempDir()
	ids, rosters := IdentityFile(filepath.Join(dir, "identity.json")), RosterFile(filepath.Join(dir, "roster.json"))
	if _, err := Open(ids, rosters, Self{}, nil); err == nil {
		t.Fatal("a new Network took a first owner without a name")
	}
	if _, ok, _ := ids.Load(); ok {
		t.Fatal("an identity was kept for a Network that did not start")
	}
	n, err := Open(ids, rosters, Self{Name: "Synthetic Node", Meta: []byte{1, 2}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !n.Identity.Genesis() || !n.owner() {
		t.Fatal("the first owner did not sign itself in")
	}
	owners := n.Roster.Owners()
	if len(owners) != 1 || owners[0].Name != "Synthetic Node" || !bytes.Equal(owners[0].Meta, []byte{1, 2}) {
		t.Fatalf("owners %+v", owners)
	}
	again, err := Open(ids, rosters, Self{Name: "Unused"}, nil)
	if err != nil || again.Identity != n.Identity || len(again.Roster.Records()) != len(n.Roster.Records()) {
		t.Fatalf("reopened %+v %v", again, err)
	}
	cfg := again.Config()
	if cfg.Network != n.Identity.Network || cfg.Keypair != n.Identity.Keypair || cfg.Roster != again.Roster || cfg.Signer.Public() != n.Identity.Signer().Public() {
		t.Fatal("Config does not name the Node")
	}
	// An identity kept without its roster is another Network's, or the
	// roster was lost: neither is started again in its place.
	other, _ := NewIdentity()
	_ = ids.Save(other)
	if _, err := Open(ids, rosters, Self{Name: "Node"}, nil); err == nil {
		t.Fatal("opened an identity its roster does not have")
	}
	joined, _ := newIdentity(n.Identity.Network)
	_ = ids.Save(joined)
	if _, err := Open(ids, MemoryRosterStore(), Self{Name: "Node"}, nil); err == nil {
		t.Fatal("opened a joined identity with no roster")
	}
}

// MemoryRosterStore is keywire's, here for brevity.
func MemoryRosterStore() keywire.RosterStore { return keywire.MemoryRosterStore() }

// host is a Node serving its Network over HTTP.
type host struct {
	node     *Node
	net      *keywire.Network
	url      string
	invites  Invites
	pairings Pairings
}

func newHost(t *testing.T, mod func(*keywire.Config, *host)) *host {
	t.Helper()
	n, err := Open(MemoryIdentity(), MemoryRosterStore(), Self{Name: "Synthetic host"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := &host{node: n}
	cfg := n.Config()
	cfg.App = testApp
	cfg.Invites = h.invites.List
	// A person decides every pairing; one with the invite also spends it.
	cfg.Approve = func(ctx context.Context, p keywire.Pairing) keywire.Approval {
		a := h.pairings.Approve(ctx, p)
		if a.Allow && p.Method == keywire.PairInvite && !h.invites.Use(p.Invite) {
			return keywire.Approval{}
		}
		return a
	}
	if mod != nil {
		mod(&cfg, h)
	}
	cfg.LoopbackSecretFile = filepath.Join(t.TempDir(), "loopback-secret")
	if h.net, err = keywire.New(cfg); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(h.net)
	t.Cleanup(func() { _ = h.net.Close(); server.Close() })
	h.url = "ws" + strings.TrimPrefix(server.URL, "http")
	return h
}

// openInvite opens an invite at h for a minute and returns its secret.
func (h *host) openInvite(t *testing.T) []byte {
	t.Helper()
	inv, _, err := h.invites.Open(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return inv.Secret[:]
}

// answer lets in or turns away the next pairing to wait at h.
func (h *host) answer(ctx context.Context, allow bool) (Pairing, error) {
	for {
		if list := h.pairings.List(); len(list) == 1 {
			if !h.pairings.Answer(list[0].ID, allow) {
				return Pairing{}, errors.New("pairing not answered")
			}
			return list[0], nil
		}
		select {
		case <-ctx.Done():
			return Pairing{}, errors.New("no pairing waited")
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func TestJoinMakesTheDeviceAnOwnerAndKeepsIt(t *testing.T) {
	h := newHost(t, nil)
	secret := h.openInvite(t)
	dir := t.TempDir()
	ids, rosters := IdentityFile(filepath.Join(dir, "identity.json")), RosterFile(filepath.Join(dir, "roster.json"))
	codes := make(chan string, 1)
	answered := make(chan Pairing, 1)
	go func() {
		p, err := h.answer(testCtx(t), true)
		if err != nil {
			t.Error(err)
		}
		answered <- p
	}()
	n, err := Join(testCtx(t), ids, rosters, JoinOptions{
		App: testApp, URL: h.url, Remote: h.node.Identity.Keypair.Public, Network: h.node.Identity.Network,
		Secret: secret, Self: Self{Name: "Synthetic joiner", Meta: []byte{3}}, Code: func(c string) { codes <- c },
		Data: []byte("synthetic data"),
	})
	if err != nil {
		t.Fatal(err)
	}
	p := <-answered
	if code := <-codes; p.Code != code || p.Name != "Synthetic joiner" || p.Kind != keywire.PairNode || p.Key != n.Identity.Keypair.Public ||
		p.Method != keywire.PairInvite || string(p.Data) != "synthetic data" {
		t.Fatalf("pairing %+v, code %s", p, code)
	}
	if n.Identity.Genesis() || n.Identity.Network != h.node.Identity.Network || !n.owner() {
		t.Fatal("the joined device is not an owner of the host's Network")
	}
	if len(h.invites.List()) != 0 {
		t.Fatal("the invite was not spent")
	}
	reopened, err := Open(ids, rosters, Self{}, nil)
	if err != nil || reopened.Identity != n.Identity {
		t.Fatalf("reopened %v", err)
	}
	var self keywire.Owner
	for _, o := range reopened.Roster.Owners() {
		if o.NoiseKey == n.Identity.Keypair.Public {
			self = o
		}
	}
	if self.Name != "Synthetic joiner" || !bytes.Equal(self.Meta, []byte{3}) {
		t.Fatalf("own record %+v", self)
	}

	// Joining again would discard a Network with the host in it.
	opts := JoinOptions{App: testApp, URL: h.url, Remote: h.node.Identity.Keypair.Public, Network: h.node.Identity.Network, Self: Self{Name: "Again"}}
	if _, err := Join(testCtx(t), ids, rosters, opts); !errors.Is(err, ErrHeld) {
		t.Fatalf("joined over a held Network: %v", err)
	}
	if again, _, _ := ids.Load(); again != n.Identity {
		t.Fatal("a refused join changed the identity")
	}
}

// A device that reaches the Node only through its relay joins there.
func TestJoinThroughARelay(t *testing.T) {
	relay, err := keywire.NewRelay(keywire.RelayConfig{})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(relay)
	t.Cleanup(func() { _ = relay.Close(); server.Close() })
	url := "ws" + strings.TrimPrefix(server.URL, "http") + "/"
	h := newHost(t, func(cfg *keywire.Config, _ *host) { cfg.Relays = func() []string { return []string{url} } })
	for deadline := time.Now().Add(5 * time.Second); len(h.net.RelayStatus()) == 0 || !h.net.RelayStatus()[0].Connected; {
		if time.Now().After(deadline) {
			t.Fatal("the host did not register at the relay")
		}
		time.Sleep(10 * time.Millisecond)
	}
	var node keywire.NodeID
	for _, o := range h.node.Roster.Owners() {
		if o.NoiseKey == h.node.Identity.Keypair.Public {
			node = o.Node
		}
	}
	secret := h.openInvite(t)
	go func() {
		if _, err := h.answer(testCtx(t), true); err != nil {
			t.Error(err)
		}
	}()
	opts := JoinOptions{
		App: testApp, URL: url, Node: node, Remote: h.node.Identity.Keypair.Public, Network: h.node.Identity.Network,
		Secret: secret, Self: Self{Name: "Synthetic joiner"},
	}
	n, err := Join(testCtx(t), MemoryIdentity(), MemoryRosterStore(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if n.Identity.Network != h.node.Identity.Network || !n.owner() {
		t.Fatal("the joined device is not an owner of the host's Network")
	}
}

func TestJoinThatFailsKeepsNothing(t *testing.T) {
	h := newHost(t, nil)
	secret := h.openInvite(t)
	ids, rosters := MemoryIdentity(), MemoryRosterStore()
	go func() {
		if _, err := h.answer(testCtx(t), false); err != nil {
			t.Error(err)
		}
	}()
	_, err := Join(testCtx(t), ids, rosters, JoinOptions{
		App: testApp, URL: h.url, Remote: h.node.Identity.Keypair.Public, Network: h.node.Identity.Network,
		Secret: secret, Self: Self{Name: "Synthetic joiner"},
	})
	if err == nil {
		t.Fatal("joined though turned away")
	}
	if _, ok, _ := ids.Load(); ok {
		t.Fatal("kept an identity")
	}
	if records, _ := rosters.Load(); len(records) != 0 {
		t.Fatal("kept a roster")
	}
	if len(h.invites.List()) == 0 {
		t.Fatal("a refused pairing spent the invite")
	}
}

func TestJoinByKnockingThroughTheGate(t *testing.T) {
	var clock atomicTime
	clock.set(time.Now())
	gate := KnockGate{Now: clock.get}
	h := newHost(t, func(cfg *keywire.Config, h *host) {
		cfg.Approve = gate.Wrap(cfg.Approve)
	})
	knocks := httptest.NewServer(h.net.Knocks())
	t.Cleanup(knocks.Close)
	join := func() (*Node, error) {
		return Join(testCtx(t), MemoryIdentity(), MemoryRosterStore(), JoinOptions{
			App: testApp, URL: "ws" + strings.TrimPrefix(knocks.URL, "http"), Remote: h.node.Identity.Keypair.Public,
			Network: h.node.Identity.Network, Self: Self{Name: "Synthetic knocker"},
		})
	}
	answer := func(allow bool) <-chan error {
		done := make(chan error, 1)
		go func() {
			for {
				if list := h.pairings.List(); len(list) == 1 {
					done <- h.pairings.AnswerCode(list[0].Code, allow)
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
		return done
	}
	answered := answer(false)
	if _, err := join(); err == nil {
		t.Fatal("joined though turned away")
	}
	if err := <-answered; err != nil {
		t.Fatal(err)
	}
	// Turned away, the gate stays shut for a while.
	if _, err := join(); err == nil || len(h.pairings.List()) != 0 {
		t.Fatal("a knock got through a shut gate")
	}
	clock.set(clock.get().Add(DefaultKnockCooldown))
	answered = answer(true)
	n, err := join()
	if err != nil || <-answered != nil || !n.owner() {
		t.Fatalf("knock let in: %v", err)
	}
}

type atomicTime struct {
	mu sync.Mutex
	t  time.Time
}

func (a *atomicTime) get() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.t
}

func (a *atomicTime) set(t time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.t = t
}
