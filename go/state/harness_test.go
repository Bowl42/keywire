package state

import (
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

const testApp = "test"

var (
	testSigner  = keywire.NewSigner([32]byte{42})
	testNetwork = keywire.GenesisNetwork(testSigner.Public())
)

func testCtx(t testing.TB) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func waitFor(t testing.TB, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// world is a Network's devices for a test: owners and members, each with a
// State, sharing one roster.
type world struct {
	t      testing.TB
	roster *keywire.Roster
	ownerN int
	// secret is the loopback secret file the world's devices share, as
	// devices of one host do, under the test's own directory.
	secret string
}

func newWorld(t testing.TB) *world {
	r, err := keywire.OpenRoster(testNetwork, keywire.MemoryRosterStore(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return &world{t: t, roster: r, secret: filepath.Join(t.TempDir(), "loopback-secret")}
}

// secretFile is the world's loopback secret file.
func (w *world) secretFile() string { return w.secret }

// device is one device of a world.
type device struct {
	key keywire.Keypair
	net *keywire.Network
	st  *State
	url string
}

// owner grants a new owner Node.
func (w *world) owner(name string) keywire.Keypair {
	kp, _ := keywire.GenerateKeypair()
	signer := testSigner
	if w.ownerN > 0 {
		signer = keywire.NewSigner([32]byte{byte(100 + w.ownerN)})
	}
	w.ownerN++
	signers.Store(kp.Public, signer)
	if err := w.roster.Grant(testSigner, keywire.Grant{Kind: keywire.GrantOwnerAdd, Signing: signer.Public(), Noise: kp.Public, Node: keywire.NodeID{byte(w.ownerN)}, Name: name}); err != nil {
		w.t.Fatal(err)
	}
	return kp
}

// member grants a new member.
func (w *world) member(name string) keywire.Keypair {
	kp, _ := keywire.GenerateKeypair()
	if err := w.roster.Grant(testSigner, keywire.Grant{Kind: keywire.GrantMember, Noise: kp.Public, Name: name, Expires: time.Now().Add(time.Hour)}); err != nil {
		w.t.Fatal(err)
	}
	return kp
}

func memStore(t testing.TB) Store {
	s, err := NewMemStore(MemLimits{})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// open opens a State with opts, a MemStore if it names none.
func openState(t testing.TB, opts Options) *State {
	t.Helper()
	if opts.Store == nil {
		opts.Store = memStore(t)
	}
	s, err := Open(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// start runs a Network for kp with st's extension, served at a URL.
func (w *world) start(kp keywire.Keypair, st *State, cfgs ...keywire.Config) *device {
	w.t.Helper()
	cfg := keywire.Config{}
	if len(cfgs) > 0 {
		cfg = cfgs[0]
	}
	return w.startExts(kp, st, cfg, st.Extension())
}

// startExts runs a Network for kp with cfg and exts, served at a URL; st
// is the device's State, if any.
func (w *world) startExts(kp keywire.Keypair, st *State, cfg keywire.Config, exts ...keywire.Extension) *device {
	t := w.t
	t.Helper()
	cfg.App, cfg.Network, cfg.Keypair, cfg.Roster = testApp, testNetwork, kp, w.roster
	cfg.LoopbackSecretFile = w.secretFile()
	cfg.Extensions = append(cfg.Extensions, exts...)
	if role, _, ok := w.roster.Admit(kp.Public); ok && role == keywire.RoleOwner && cfg.Signer.Public() == [32]byte{} {
		cfg.Signer = w.signerOf(kp)
	}
	n, err := keywire.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(n)
	t.Cleanup(func() { _ = n.Close(); server.Close() })
	return &device{key: kp, net: n, st: st, url: "ws" + strings.TrimPrefix(server.URL, "http")}
}

var signers sync.Map

func (w *world) signerOf(kp keywire.Keypair) keywire.Signer {
	if s, ok := signers.Load(kp.Public); ok {
		return s.(keywire.Signer)
	}
	return keywire.Signer{}
}

// connect connects a to b and waits until both States see it.
func connect(t testing.TB, a, b *device) {
	t.Helper()
	if err := a.net.Connect(testCtx(t), b.url, b.key.Public); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		return a.sees(b) && b.sees(a)
	})
}

// sees reports whether d's State, if it has one, holds a connection to o.
func (d *device) sees(o *device) bool {
	if d.st == nil {
		return true
	}
	_, ok := d.st.connTo(o.key.Public)
	return ok
}

// client is a Client of b's State from a.
func client(t testing.TB, a, b *device) *Client {
	t.Helper()
	if !a.sees(b) {
		t.Fatal("not connected")
	}
	cl, err := NewClient(ForPeer(a.net, b.key.Public), ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

// pair is an owner Node serving st and a member connected to it, with
// a Client of the Node.
type pair struct {
	w      *world
	node   *device
	member *device
	cl     *Client
}

// newPair starts a Node serving node and a member with a State of no
// collections, connected.
func newPair(t testing.TB, node *State, opts ...Options) *pair {
	t.Helper()
	w := newWorld(t)
	nk, mk := w.owner("Node"), w.member("Phone")
	var mo Options
	if len(opts) > 0 {
		mo = opts[0]
	}
	p := &pair{w: w, node: w.start(nk, node), member: w.start(mk, openState(t, mo))}
	connect(t, p.member, p.node)
	p.cl = client(t, p.member, p.node)
	return p
}

// failureCode is err's Failure code, or "".
func failureCode(err error) string {
	var f *Failure
	if errors.As(err, &f) {
		return f.Code
	}
	return ""
}

// put writes rows to collection in one update.
func put(t *testing.T, s *State, collection string, kv ...string) {
	t.Helper()
	if err := s.Update(t.Context(), func(tx Tx) error {
		for i := 0; i < len(kv); i += 2 {
			if err := tx.Put(collection, kv[i], []byte(kv[i+1])); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func del(t *testing.T, s *State, collection string, ids ...string) {
	t.Helper()
	if err := s.Update(t.Context(), func(tx Tx) error {
		for _, id := range ids {
			if err := tx.Delete(collection, id); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// next is the subscription's next batch, within a deadline.
func next(t *testing.T, s *Subscription) Batch {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, err := s.Next(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// rowsOf are a batch's rows as id=data, "-" for a deletion.
func rowsOf(b Batch) string {
	var parts []string
	for _, r := range b.Rows {
		if r.Deleted {
			parts = append(parts, r.ID+"-")
		} else {
			parts = append(parts, r.ID+"="+string(r.Data))
		}
	}
	return strings.Join(parts, " ")
}

var owned = Collection{Name: "tasks", Mode: Owned, Access: Members}
