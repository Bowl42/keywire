package keywire

import (
	"bytes"
	"errors"
	"io"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

// faultyGuestStore is a GuestRosterStore whose calls can be made to fail.
type faultyGuestStore struct {
	inner                          GuestRosterStore
	failLoad, failSave, failDelete atomic.Bool
	saves, loads                   atomic.Int32
}

var errSynthetic = errors.New("synthetic store failure")

func newFaultyGuestStore() *faultyGuestStore {
	return &faultyGuestStore{inner: MemoryGuestRosterStore()}
}

func (s *faultyGuestStore) Networks() ([]NetworkID, error) { return s.inner.Networks() }
func (s *faultyGuestStore) Load(id NetworkID) ([][]byte, error) {
	s.loads.Add(1)
	if s.failLoad.Load() {
		return nil, errSynthetic
	}
	return s.inner.Load(id)
}
func (s *faultyGuestStore) Save(id NetworkID, records [][]byte) error {
	if s.failSave.Load() {
		return errSynthetic
	}
	s.saves.Add(1)
	return s.inner.Save(id, records)
}
func (s *faultyGuestStore) Delete(id NetworkID) error {
	if s.failDelete.Load() {
		return errSynthetic
	}
	return s.inner.Delete(id)
}

// records returns what the store keeps for id, and whether it tracks it.
func (s *faultyGuestStore) records(t *testing.T, id NetworkID) ([][]byte, bool) {
	t.Helper()
	ids, err := s.inner.Networks()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(ids, id) {
		return nil, false
	}
	records, err := s.inner.Load(id)
	if err != nil {
		t.Fatal(err)
	}
	return records, slices.Contains(ids, id)
}

type hookCall struct {
	network NetworkID
	code    string
	err     error
}

type hookLog struct {
	mu    sync.Mutex
	calls []hookCall
	// also runs inside the hook, if set.
	also func()
}

func (h *hookLog) add(network NetworkID, code string, err error) {
	h.mu.Lock()
	h.calls = append(h.calls, hookCall{network, code, err})
	also := h.also
	h.mu.Unlock()
	if also != nil {
		also()
	}
}

func (h *hookLog) codes() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var codes []string
	for _, c := range h.calls {
		codes = append(codes, c.code)
	}
	return codes
}

// guestNet is a Network whose devices are guests of the serving Node:
// base is its genesis owner's roster, which signs its records.
type guestNet struct {
	id      NetworkID
	genesis Signer
	base    *Roster
}

func newGuestNet(t *testing.T, seed byte) *guestNet {
	t.Helper()
	signer := NewSigner([32]byte{seed})
	id := GenesisNetwork(signer.Public())
	base, err := OpenRoster(id, MemoryRosterStore(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	grantTest(t, base, signer, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: guestKey(seed).Public, Node: NodeID{seed}, Name: "Synthetic owner"})
	return &guestNet{id: id, genesis: signer, base: base}
}

// device grants a member of g the key of seed, signed by signer (the
// genesis owner if zero), and runs it as a Network of its own roster.
func (g *guestNet) device(t *testing.T, seed byte, signer ...Signer) *Network {
	t.Helper()
	s := g.genesis
	if len(signer) != 0 {
		s = signer[0]
	}
	kp := guestKey(seed)
	grantTest(t, g.base, s, Grant{Kind: GrantMember, Noise: kp.Public, Name: "Synthetic member", Expires: time.Now().Add(time.Hour), Signing: NewSigner([32]byte{seed, 1}).Public()})
	r, err := OpenRoster(g.id, MemoryRosterStore(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	g.sync(t, r)
	n, err := New(Config{App: testApp, Network: g.id, Keypair: kp, Signer: NewSigner([32]byte{seed, 1}), Roster: r, Passive: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n
}

// sync gives r every record of g's base roster, as roster sync would.
func (g *guestNet) sync(t *testing.T, r *Roster) {
	t.Helper()
	if _, err := r.Apply(g.base.Records()); err != nil {
		t.Fatal(err)
	}
}

type revFixture struct {
	t      *testing.T
	cfg    Config
	node   *Network
	server *httptest.Server
	url    string
	store  *faultyGuestStore
	hook   *hookLog
}

func newRevFixture(t *testing.T, configure ...func(*Config)) *revFixture {
	t.Helper()
	signer, kp := NewSigner([32]byte{90}), guestKey(91)
	id := GenesisNetwork(signer.Public())
	r, err := OpenRoster(id, MemoryRosterStore(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	grantTest(t, r, signer, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: kp.Public, Node: NodeID{90}, Name: "Synthetic Node"})
	f := &revFixture{t: t, store: newFaultyGuestStore(), hook: &hookLog{}}
	f.cfg = Config{App: testApp, Network: id, Keypair: kp, Signer: signer, Roster: r, Guests: &guestApp{}, GuestRosters: f.store, OnGuestRosterError: f.hook.add, Passive: true}
	for _, c := range configure {
		c(&f.cfg)
	}
	f.start()
	return f
}

func (f *revFixture) start() {
	f.t.Helper()
	n, err := New(f.cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	f.node, f.server = n, httptest.NewServer(n)
	f.url = "ws" + strings.TrimPrefix(f.server.URL, "http")
	f.t.Cleanup(f.stop)
}

func (f *revFixture) stop() {
	f.server.Close()
	_ = f.node.Close()
}

func (f *revFixture) share(grantee NetworkID) []byte {
	f.t.Helper()
	share, err := f.node.SignShare([16]byte{1}, Grantee{ID: grantee}, []byte("grant"), time.Time{})
	if err != nil {
		f.t.Fatal(err)
	}
	return share
}

func (f *revFixture) dial(dev *Network) (*Conn, error) {
	f.t.Helper()
	return dev.DialGuest(testCtx(f.t), f.url, f.cfg.Network, f.cfg.Keypair.Public, f.share(dev.cfg.Network))
}

// rawDial dials dev with its own pushes off, for a test that pushes by
// hand on the connection: none of its own is then in progress.
func (f *revFixture) rawDial(dev *Network) *Conn {
	f.t.Helper()
	defer swapPushing(false)()
	return f.mustDial(dev)
}

func (f *revFixture) mustDial(dev *Network) *Conn {
	f.t.Helper()
	c, err := f.dial(dev)
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

// waitStored waits until the store keeps records of id for which ok holds.
func (f *revFixture) waitStored(id NetworkID, what string, ok func([][]byte) bool) {
	f.t.Helper()
	waitFor(f.t, what, func() bool {
		records, tracked := f.store.records(f.t, id)
		return tracked && ok(records)
	})
}

func holds(records [][]byte, want ...[]byte) bool {
	for _, w := range want {
		if !slices.ContainsFunc(records, func(r []byte) bool { return bytes.Equal(r, w) }) {
			return false
		}
	}
	return true
}

// lastRecord is the record g's base roster signed last.
func (g *guestNet) revoke(t *testing.T, key Key) []byte {
	t.Helper()
	before := g.base.Records()
	grantTest(t, g.base, g.genesis, Grant{Kind: GrantRevoke, Noise: key})
	for _, r := range g.base.Records() {
		if !slices.ContainsFunc(before, func(b []byte) bool { return bytes.Equal(b, r) }) {
			return r
		}
	}
	t.Fatal("no revoke signed")
	return nil
}

func waitClosed(t *testing.T, c *Conn, what string) {
	t.Helper()
	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal(what)
	}
}

func stillOpen(t *testing.T, c *Conn, what string) {
	t.Helper()
	select {
	case <-c.Done():
		t.Fatal(what)
	case <-time.After(1500 * time.Millisecond):
	}
}

func TestGuestRevocationPushAccepted(t *testing.T) {
	f := newRevFixture(t)
	g := newGuestNet(t, 30)
	genesis := g.base.Records()
	a := g.device(t, 31)
	f.mustDial(a)
	f.waitStored(g.id, "the push was not saved", func(r [][]byte) bool { return len(r) == 1 && holds(r, genesis...) })
	if got := f.node.GuestNetworks(); len(got) != 1 || got[0] != g.id {
		t.Fatalf("tracked %v", got)
	}
	saves := f.store.saves.Load()
	// The same set pushed again changes nothing and saves nothing.
	b := g.device(t, 32)
	f.mustDial(b)
	time.Sleep(time.Second)
	if f.store.saves.Load() != saves {
		t.Fatal("an unchanged push saved")
	}
	if len(f.hook.codes()) != 0 {
		t.Fatalf("an accepted push reported %v", f.hook.codes())
	}
}

func TestGuestRevocationLiveClose(t *testing.T) {
	f := newRevFixture(t)
	g := newGuestNet(t, 30)
	a, b := g.device(t, 31), g.device(t, 32)
	ca := f.mustDial(a)
	f.mustDial(b)
	revoke := g.revoke(t, a.cfg.Keypair.Public)
	g.sync(t, b.cfg.Roster)
	f.waitStored(g.id, "the revoke was not saved", func(r [][]byte) bool { return holds(r, revoke) })
	waitClosed(t, ca, "the revoked guest stayed connected")
	if _, err := f.dial(a); err == nil {
		t.Fatal("the revoked guest got in again")
	}
}

func TestGuestRevocationOwnerRemove(t *testing.T) {
	f := newRevFixture(t)
	g := newGuestNet(t, 30)
	second := NewSigner([32]byte{40})
	grantTest(t, g.base, g.genesis, Grant{Kind: GrantOwnerAdd, Signing: second.Public(), Noise: guestKey(40).Public, Node: NodeID{40}, Name: "Second owner"})
	c := g.device(t, 33, second)
	b := g.device(t, 32)
	cc := f.mustDial(c)
	f.mustDial(b)
	// The genesis owner removes the second owner, re-signing none of its
	// members: the device it admitted loses its chain.
	grantTest(t, g.base, g.genesis, Grant{Kind: GrantOwnerRemove, Signing: second.Public()})
	g.sync(t, b.cfg.Roster)
	waitClosed(t, cc, "a guest whose owner was removed stayed connected")
	if _, err := f.dial(c); err == nil {
		t.Fatal("a guest whose owner was removed got in")
	}
}

// rawPush opens a revocation push on c and writes frames, then reads how
// the Node ends the stream.
func rawPush(t *testing.T, c *Conn, frames ...[]byte) error {
	t.Helper()
	st, err := c.openServiceStream(testCtx(t), serviceRevocations)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.SetDeadline(time.Now().Add(5 * time.Second))
	for _, frame := range frames {
		if _, err := st.Write(frame); err != nil {
			return err
		}
	}
	_ = st.CloseWrite()
	_, err = st.Read(make([]byte, 1))
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func revocationFrame(t *testing.T, records ...[]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := writeRevocations(&b, records); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func requirePushRefused(t *testing.T, err error) {
	t.Helper()
	var re *ResetError
	if !errors.As(err, &re) || re.Code != mux.CodeRefused {
		t.Fatalf("not refused: %v", err)
	}
}

func TestGuestRevocationBatchRefusedWhole(t *testing.T) {
	f := newRevFixture(t)
	g := newGuestNet(t, 30)
	a := g.device(t, 31)
	victim := guestKey(50)
	f.mustDial(g.device(t, 32))
	f.waitStored(g.id, "the push was not saved", func(r [][]byte) bool { return len(r) == 1 })
	ca := f.rawDial(a)
	first := g.revoke(t, guestKey(51).Public)
	second := g.revoke(t, victim.Public)
	bad := bytes.Clone(second)
	bad[len(bad)-1] ^= 1
	memberRecord := a.cfg.Roster.Credentials(a.cfg.Keypair.Public)[0]
	other := newGuestNet(t, 60)
	foreign := other.revoke(t, victim.Public)
	cases := []struct {
		name   string
		frames [][]byte
		code   string
	}{
		{"a flipped byte", [][]byte{revocationFrame(t, second, bad)}, "signature"},
		{"a member record", [][]byte{revocationFrame(t, second, memberRecord)}, "kind"},
		{"another Network's record", [][]byte{revocationFrame(t, second, foreign)}, "signature"},
		{"a zero length", [][]byte{{0, 0, 0, 0}}, "decode"},
		{"a length over 65536", [][]byte{{0, 1, 0, 1}}, "decode"},
		{"an empty batch", [][]byte{revocationFrame(t)}, "decode"},
	}
	for _, c := range cases {
		requirePushRefused(t, rawPush(t, ca, c.frames...))
		if records, _ := f.store.records(t, g.id); holds(records, second) {
			t.Fatalf("%s: part of a refused batch was saved", c.name)
		}
		if codes := f.hook.codes(); len(codes) == 0 || codes[len(codes)-1] != c.code {
			t.Fatalf("%s: reported %v, want %s", c.name, codes, c.code)
		}
	}
	// 513 records, or one of 1537 bytes, refuse before any is parsed.
	for _, records := range [][][]byte{slices.Repeat([][]byte{make([]byte, roster.MinEnvelopeSize)}, 513), {make([]byte, 1537)}} {
		b, err := proto.Marshal(&wirepb.GuestRevocations{Records: records})
		if err != nil {
			t.Fatal(err)
		}
		frame := append([]byte{0, 0, byte(len(b) >> 8), byte(len(b))}, b...)
		requirePushRefused(t, rawPush(t, ca, frame))
		if codes := f.hook.codes(); codes[len(codes)-1] != "decode" {
			t.Fatalf("reported %v", codes)
		}
	}
	// A batch whose signer's owner-add comes only in a later batch is
	// refused; the batch before it stays in effect.
	third := NewSigner([32]byte{41})
	grantTest(t, g.base, g.genesis, Grant{Kind: GrantOwnerAdd, Signing: third.Public(), Noise: guestKey(41).Public, Node: NodeID{41}, Name: "Third owner"})
	add := g.base.Records()[slices.IndexFunc(g.base.Records(), func(r []byte) bool { return bytes.Contains(r, []byte("Third owner")) })]
	grantTest(t, g.base, third, Grant{Kind: GrantRevoke, Noise: guestKey(52).Public})
	thirdKey := third.Public()
	thirdRevoke := g.base.Records()[slices.IndexFunc(g.base.Records(), func(r []byte) bool {
		return bytes.Equal(r[1:33], thirdKey[:]) && len(r) < 150
	})]
	requirePushRefused(t, rawPush(t, ca, revocationFrame(t, first), revocationFrame(t, thirdRevoke), revocationFrame(t, add)))
	records, _ := f.store.records(t, g.id)
	if !holds(records, first) || holds(records, thirdRevoke) || holds(records, add) {
		t.Fatal("the batches before the refused one were not kept, or after it taken")
	}
	if codes := f.hook.codes(); codes[len(codes)-1] != "not_owner" {
		t.Fatalf("reported %v", codes)
	}
	// The pushing guest stays connected.
	stillOpen(t, ca, "a refused push closed the guest")
}

func TestGuestRevocationServiceRefused(t *testing.T) {
	f := newRevFixture(t)
	g := newGuestNet(t, 30)
	a := g.device(t, 31)
	// Without a share: only invite redemption.
	c, err := a.DialGuest(testCtx(t), f.url, f.cfg.Network, f.cfg.Keypair.Public, nil)
	if err != nil {
		t.Fatal(err)
	}
	requirePushRefused(t, rawPush(t, c, revocationFrame(t, g.base.Records()...)))
	// An anonymous guest with a share.
	anon := guestKey(70)
	share, err := f.node.SignShare([16]byte{1}, Grantee{ID: [32]byte(anon.Public), Anonymous: true}, []byte("grant"), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	ac, err := DialAnonymous(testCtx(t), testApp, f.url, f.cfg.Network, f.cfg.Keypair.Public, anon, share)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ac.Close() }()
	requirePushRefused(t, rawPush(t, ac, revocationFrame(t, g.base.Records()...)))
	// A second push while one is served.
	ca := f.rawDial(a)
	st, err := ca.openServiceStream(testCtx(t), serviceRevocations)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Reset(CodeCancel)
	if _, err := st.Write(revocationFrame(t, g.base.Records()...)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	requirePushRefused(t, rawPush(t, ca, revocationFrame(t, g.base.Records()...)))
}

func TestGuestRevocationSaveBeforeEffect(t *testing.T) {
	f := newRevFixture(t)
	g := newGuestNet(t, 30)
	a, b := g.device(t, 31), g.device(t, 32)
	ca := f.mustDial(a)
	f.waitStored(g.id, "the push was not saved", func(r [][]byte) bool { return len(r) == 1 })
	cb := f.rawDial(b)
	f.store.failSave.Store(true)
	revoke := g.revoke(t, a.cfg.Keypair.Public)
	requirePushRefused(t, rawPush(t, cb, revocationFrame(t, revoke)))
	if records, _ := f.store.records(t, g.id); holds(records, revoke) {
		t.Fatal("a failed save was kept")
	}
	if codes := f.hook.codes(); len(codes) != 1 || codes[0] != "save" {
		t.Fatalf("reported %v", codes)
	}
	stillOpen(t, ca, "a revoke whose save failed closed its guest")
	// Admission is unchanged too.
	if _, err := f.dial(a); err != nil {
		t.Fatalf("a revoke whose save failed refused its guest: %v", err)
	}
	// Tracking a new Network saves first: a failing save refuses it.
	other := newGuestNet(t, 60)
	if _, err := f.dial(other.device(t, 61)); err == nil {
		t.Fatal("a guest got in though its Network could not be tracked")
	}
	if _, tracked := f.store.records(t, other.id); tracked || len(f.node.GuestNetworks()) != 1 {
		t.Fatal("a Network was tracked unsaved")
	}
	f.store.failSave.Store(false)
	requirePushRefused(t, rawPush(t, cb, revocationFrame(t, bytes.Clone(revoke[:len(revoke)-1]))))
	if err := rawPush(t, cb, revocationFrame(t, revoke)); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, ca, "the revoked guest stayed connected once saved")
}

func TestGuestRevocationRestart(t *testing.T) {
	f := newRevFixture(t)
	g := newGuestNet(t, 30)
	a, b := g.device(t, 31), g.device(t, 32)
	f.mustDial(b)
	revoke := g.revoke(t, a.cfg.Keypair.Public)
	g.sync(t, b.cfg.Roster)
	f.waitStored(g.id, "the revoke was not saved", func(r [][]byte) bool { return holds(r, revoke) })
	f.stop()
	f.start()
	if got := f.node.GuestNetworks(); len(got) != 1 || got[0] != g.id {
		t.Fatalf("tracked after a restart: %v", got)
	}
	if _, err := f.dial(a); err == nil {
		t.Fatal("a restart forgot a revoke")
	}
	f.mustDial(b)
}

func TestGuestRevocationLimit(t *testing.T) {
	f := newRevFixture(t, func(c *Config) { c.Limits.MaxGuestNetworks = 1 })
	g, other := newGuestNet(t, 30), newGuestNet(t, 60)
	a := g.device(t, 31)
	f.mustDial(a)
	if _, err := f.dial(other.device(t, 61)); err == nil {
		t.Fatal("a guest of a new Network got in past MaxGuestNetworks")
	}
	codes := f.hook.codes()
	if len(codes) != 1 || codes[0] != "full" || !errors.Is(f.hook.calls[0].err, ErrGuestNetworksFull) || f.hook.calls[0].network != other.id {
		t.Fatalf("reported %+v", f.hook.calls)
	}
	f.mustDial(g.device(t, 32))
	if len(f.node.GuestNetworks()) != 1 {
		t.Fatal("tracked past the limit")
	}
}

func TestGuestRevocationOverFullStore(t *testing.T) {
	f := newRevFixture(t)
	seeds := []byte{30, 60, 80}
	nets := make([]*guestNet, len(seeds))
	victims := make([]*Network, len(seeds))
	for i, seed := range seeds {
		g := newGuestNet(t, seed)
		nets[i] = g
		victims[i] = g.device(t, seed+1)
		b := g.device(t, seed+2)
		f.mustDial(b)
		revoke := g.revoke(t, victims[i].cfg.Keypair.Public)
		g.sync(t, b.cfg.Roster)
		f.waitStored(g.id, "the revoke was not saved", func(r [][]byte) bool { return holds(r, revoke) })
	}
	f.stop()
	f.cfg.Limits.MaxGuestNetworks = 2
	f.start()
	if len(f.node.GuestNetworks()) != 3 {
		t.Fatal("an over-full store was not kept whole")
	}
	for _, v := range victims {
		if _, err := f.dial(v); err == nil {
			t.Fatal("a Network over the limit lost its revocations")
		}
	}
	fresh := newGuestNet(t, 100)
	newcomer := fresh.device(t, 101)
	if _, err := f.dial(newcomer); err == nil {
		t.Fatal("a new Network was tracked over the limit")
	}
	if err := f.node.ForgetGuestNetwork(nets[0].id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.dial(newcomer); err == nil {
		t.Fatal("a new Network was tracked at the limit")
	}
	if err := f.node.ForgetGuestNetwork(nets[1].id); err != nil {
		t.Fatal(err)
	}
	f.mustDial(newcomer)
	want := []NetworkID{nets[2].id, fresh.id}
	slices.SortFunc(want, func(a, b NetworkID) int { return bytes.Compare(a[:], b[:]) })
	if got := f.node.GuestNetworks(); !slices.Equal(got, want) {
		t.Fatalf("GuestNetworks %v, want %v", got, want)
	}
}

func TestGuestRevocationForget(t *testing.T) {
	f := newRevFixture(t)
	g := newGuestNet(t, 30)
	a, b := g.device(t, 31), g.device(t, 32)
	cb := f.mustDial(b)
	revoke := g.revoke(t, a.cfg.Keypair.Public)
	g.sync(t, b.cfg.Roster)
	f.waitStored(g.id, "the revoke was not saved", func(r [][]byte) bool { return holds(r, revoke) })
	if _, err := f.dial(a); err == nil {
		t.Fatal("the revoked guest got in")
	}
	f.store.failDelete.Store(true)
	if err := f.node.ForgetGuestNetwork(g.id); !errors.Is(err, errSynthetic) {
		t.Fatalf("a failing Delete: %v", err)
	}
	if codes := f.hook.codes(); len(codes) != 1 || codes[0] != "delete" {
		t.Fatalf("reported %v", codes)
	}
	if _, err := f.dial(a); err == nil || len(f.node.GuestNetworks()) != 1 {
		t.Fatal("a failed Forget changed something")
	}
	f.store.failDelete.Store(false)
	if err := f.node.ForgetGuestNetwork(g.id); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, cb, "Forget left a guest connected")
	if _, tracked := f.store.records(t, g.id); tracked || len(f.node.GuestNetworks()) != 0 {
		t.Fatal("Forget kept the Network")
	}
	// Tracked again from none: the revoked device gets in, until a current
	// device pushes again.
	ca := f.mustDial(a)
	if got := f.node.GuestNetworks(); len(got) != 1 || got[0] != g.id {
		t.Fatalf("not tracked again: %v", got)
	}
	f.mustDial(b)
	waitClosed(t, ca, "the revoked guest stayed connected after a push")
}

func TestGuestRevocationStatements(t *testing.T) {
	f := newRevFixture(t)
	g := newGuestNet(t, 30)
	a, b := g.device(t, 31), g.device(t, 32)
	f.mustDial(a)
	f.waitStored(g.id, "the push was not saved", func(r [][]byte) bool { return len(r) == 1 })
	st, err := SignStatement(a.cfg.Signer, g.id, "doc.approve", []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	proof := a.cfg.Roster.SignerProof(a.cfg.Signer.Public())
	if who, err := f.node.VerifyGuestStatement(g.id, st, "doc.approve", proof); err != nil || who.Key != a.cfg.Keypair.Public {
		t.Fatalf("verified %+v, %v", who, err)
	}
	var se *StatementError
	if _, err := f.node.VerifyGuestStatement(newGuestNet(t, 60).id, st, "doc.approve", proof); !errors.As(err, &se) || se.Code != "signature" {
		t.Fatalf("another Network: %v", err)
	}
	other := newGuestNet(t, 60)
	ost, err := SignStatement(a.cfg.Signer, other.id, "doc.approve", []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.node.VerifyGuestStatement(other.id, ost, "doc.approve", proof); !errors.As(err, &se) || se.Code != "untracked" {
		t.Fatalf("an untracked Network: %v", err)
	}
	f.mustDial(b)
	g.revoke(t, a.cfg.Keypair.Public)
	g.sync(t, b.cfg.Roster)
	waitFor(t, "the revoke did not end the statement", func() bool {
		_, err := f.node.VerifyGuestStatement(g.id, st, "doc.approve", proof)
		return errors.As(err, &se) && se.Code == "not_signer"
	})
	if _, err := VerifyStatementProof(Domain{}, g.id, st, "doc.approve", proof, time.Now()); err != nil {
		t.Fatalf("VerifyStatementProof changed: %v", err)
	}
	f.store.failLoad.Store(true)
	f.stop()
	f.start()
	if _, err := f.node.VerifyGuestStatement(g.id, st, "doc.approve", proof); !errors.Is(err, errSynthetic) {
		t.Fatalf("a failing Load: %v", err)
	}
	if codes := f.hook.codes(); codes[len(codes)-1] != "load" {
		t.Fatalf("reported %v", codes)
	}
}

func TestGuestRevocationLoadFailsClosed(t *testing.T) {
	f := newRevFixture(t)
	g := newGuestNet(t, 30)
	a := g.device(t, 31)
	c := f.mustDial(a)
	f.waitStored(g.id, "the push was not saved", func(r [][]byte) bool { return len(r) == 1 })
	_ = c.Close()
	waitFor(t, "the guest roster stayed held", func() bool {
		gr := f.node.cfg.guestRosters
		gr.mu.Lock()
		e := gr.networks[g.id]
		gr.mu.Unlock()
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.state == nil
	})
	f.store.failLoad.Store(true)
	if _, err := f.dial(a); err == nil {
		t.Fatal("a guest got in though its guest roster did not load")
	}
	if codes := f.hook.codes(); len(codes) != 1 || codes[0] != "load" {
		t.Fatalf("reported %v", codes)
	}
	f.store.failLoad.Store(false)
	f.mustDial(a)
}

func TestGuestRevocationInviteOnly(t *testing.T) {
	f := newRevFixture(t)
	g := newGuestNet(t, 30)
	a, b := g.device(t, 31), g.device(t, 32)
	// An untracked Network's guest with no share tracks nothing.
	if _, err := a.DialGuest(testCtx(t), f.url, f.cfg.Network, f.cfg.Keypair.Public, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.node.GuestNetworks()) != 0 {
		t.Fatal("an invite-only guest tracked its Network")
	}
	f.mustDial(b)
	g.revoke(t, a.cfg.Keypair.Public)
	g.sync(t, b.cfg.Roster)
	waitFor(t, "the revoke was not saved", func() bool {
		r, _ := f.store.records(t, g.id)
		return len(r) == 2
	})
	// A tracked Network's guest with no share is judged against it.
	if _, err := a.DialGuest(testCtx(t), f.url, f.cfg.Network, f.cfg.Keypair.Public, nil); err == nil {
		t.Fatal("a revoked guest with no share got in")
	}
}

func TestGuestRevocationAnonymousOnly(t *testing.T) {
	f := newRevFixture(t, func(c *Config) {
		c.GuestRosters, c.OnGuestRosterError, c.AnonymousGuestsOnly = nil, nil, true
	})
	g := newGuestNet(t, 30)
	if _, err := f.dial(g.device(t, 31)); err == nil {
		t.Fatal("an anonymous-only Node took a Network guest")
	}
	anon := guestKey(70)
	share, err := f.node.SignShare([16]byte{1}, Grantee{ID: [32]byte(anon.Public), Anonymous: true}, []byte("grant"), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	c, err := DialAnonymous(testCtx(t), testApp, f.url, f.cfg.Network, f.cfg.Keypair.Public, anon, share)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if len(f.node.GuestNetworks()) != 0 {
		t.Fatal("tracked a Network")
	}
	if _, err := f.node.VerifyGuestStatement(g.id, Statement{}, "doc.approve", nil); err == nil {
		t.Fatal("verified with no guest rosters")
	}
}

func TestGuestRevocationConfig(t *testing.T) {
	f := newRevFixture(t)
	base := f.cfg
	base.Roster, _ = OpenRoster(base.Network, MemoryRosterStore(), time.Now)
	for _, c := range []struct {
		name string
		edit func(*Config)
	}{
		{"Guests without GuestRosters", func(c *Config) { c.GuestRosters, c.OnGuestRosterError = nil, nil }},
		{"GuestRosters without Guests", func(c *Config) { c.Guests = nil }},
		{"AnonymousGuestsOnly with GuestRosters", func(c *Config) { c.AnonymousGuestsOnly = true }},
		{"AnonymousGuestsOnly without Guests", func(c *Config) {
			c.Guests, c.GuestRosters, c.OnGuestRosterError, c.AnonymousGuestsOnly = nil, nil, nil, true
		}},
		{"OnGuestRosterError without GuestRosters", func(c *Config) { c.GuestRosters, c.AnonymousGuestsOnly = nil, true }},
		{"MaxGuestNetworks over 1<<20", func(c *Config) { c.Limits.MaxGuestNetworks = MaxGuestNetworks + 1 }},
		{"MaxGuestNetworks negative", func(c *Config) { c.Limits.MaxGuestNetworks = -1 }},
		{"a store listing this Node's Network", func(c *Config) {
			s := MemoryGuestRosterStore()
			_ = s.Save(c.Network, nil)
			c.GuestRosters = s
		}},
		{"a failing store", func(c *Config) { c.GuestRosters = errorStore{} }},
		{"a store listing a Network twice", func(c *Config) { c.GuestRosters = twiceStore{MemoryGuestRosterStore()} }},
	} {
		cfg := base
		c.edit(&cfg)
		if n, err := New(cfg); err == nil {
			_ = n.Close()
			t.Fatalf("%s: New took it", c.name)
		}
	}
	cfg := base
	cfg.Limits.MaxGuestNetworks = MaxGuestNetworks
	n, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_ = n.Close()
	if DefaultLimits().MaxGuestNetworks != 64 {
		t.Fatal("MaxGuestNetworks does not default to 64")
	}
}

type errorStore struct{ GuestRosterStore }

func (errorStore) Networks() ([]NetworkID, error) { return nil, errSynthetic }

type twiceStore struct{ GuestRosterStore }

func (twiceStore) Networks() ([]NetworkID, error) { return []NetworkID{{1}, {1}}, nil }

func TestGuestRevocationHookHoldsNoLock(t *testing.T) {
	f := newRevFixture(t, func(c *Config) { c.Limits.MaxGuestNetworks = 1 })
	f.hook.also = func() { _ = f.node.GuestNetworks() }
	g, other := newGuestNet(t, 30), newGuestNet(t, 60)
	f.mustDial(g.device(t, 31))
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = f.dial(other.device(t, 61))
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a hook calling GuestNetworks deadlocked")
	}
	if codes := f.hook.codes(); len(codes) != 1 || codes[0] != "full" {
		t.Fatalf("reported %v", codes)
	}
}

func TestGuestRevocationGuestPushingNothing(t *testing.T) {
	f := newRevFixture(t)
	g := newGuestNet(t, 30)
	defer swapPushing(false)()
	co := f.mustDial(g.device(t, 31))
	if co.pusher != nil {
		t.Fatal("pushing was not off")
	}
	stillOpen(t, co, "a guest pushing nothing was closed")
	if records, tracked := f.store.records(t, g.id); !tracked || len(records) != 0 {
		t.Fatal("a guest pushing nothing was not tracked")
	}
}

// swapPushing turns the guest side's pushes off or on, for a test of a
// guest that pushes nothing, and returns the function that turns them back.
func swapPushing(on bool) func() {
	old := pushRevocations.Swap(on)
	return func() { pushRevocations.Store(old) }
}

func TestRevocationBatches(t *testing.T) {
	small := bytes.Repeat([]byte{1}, 142)
	set := make([][]byte, 600)
	for i := range set {
		set[i] = small
	}
	batches := revocationBatches(set)
	if len(batches) != 2 {
		t.Fatalf("%d batches", len(batches))
	}
	total := 0
	for _, b := range batches {
		total += len(b)
		if len(b) > roster.MaxBatch || len(revocationFrame(t, b...))-4 > maxRevocationFrame {
			t.Fatal("a batch over its bounds")
		}
	}
	if total != 600 {
		t.Fatal("records lost")
	}
	big := bytes.Repeat([]byte{1}, 1536)
	batches = revocationBatches(slices.Repeat([][]byte{big}, 100))
	for _, b := range batches {
		if len(revocationFrame(t, b...))-4 > maxRevocationFrame {
			t.Fatal("a batch over 65536 bytes")
		}
	}
}

// TestGuestRevocationGenesisRetire: a guest whose Network retired its
// genesis owner pushes the genesis-retire to a Node stating it reads them,
// whose guest roster then counts nothing the genesis signs; to a Node that
// does not, it pushes the set without it, which that Node takes whole.
func TestGuestRevocationGenesisRetire(t *testing.T) {
	f := newRevFixture(t)
	g := newGuestNet(t, 30)
	second := NewSigner([32]byte{40})
	grantTest(t, g.base, g.genesis, Grant{Kind: GrantOwnerAdd, Signing: second.Public(), Noise: guestKey(40).Public, Node: NodeID{40}, Name: "Second owner"})
	if err := g.base.RemoveOwner(second, g.genesis.Public()); err != nil {
		t.Fatal(err)
	}
	if !g.base.Retired() || g.base.Orphaned() {
		t.Fatal("not retired")
	}
	retires := func(records [][]byte) int {
		n := 0
		for _, env := range records {
			var p wirepb.RecordPayload
			if len(env) > roster.EnvelopeHeaderSize && proto.Unmarshal(env[roster.EnvelopeHeaderSize:], &p) == nil && p.Kind == wirepb.RecordKind_RECORD_KIND_GENESIS_RETIRE {
				n++
			}
		}
		return n
	}
	full, without := g.base.revocations(true), g.base.revocations(false)
	if retires(full) != 1 || retires(without) != 0 || len(without) != len(full)-1 {
		t.Fatalf("sets of %d and %d records", len(full), len(without))
	}
	// To a Node that does not state the feature: the set without it.
	old := g.device(t, 31, second)
	c := f.rawDial(old)
	if c.features&featureGenesisRetire == 0 {
		t.Fatal("the feature not stated")
	}
	startPusher(c, old.cfg.Roster, false)
	f.waitStored(g.id, "the set without genesis-retires was not saved", func(r [][]byte) bool { return holds(r, without...) })
	if records, _ := f.store.records(t, g.id); retires(records) != 0 {
		t.Fatal("a genesis-retire pushed to a Node not stating the feature")
	}
	// To one that does: the whole set, after which the retired genesis
	// owner's grants no longer count on the Node.
	f.mustDial(g.device(t, 32, second))
	f.waitStored(g.id, "the genesis-retire was not saved", func(r [][]byte) bool { return retires(r) == 1 })
	if len(f.hook.codes()) != 0 {
		t.Fatalf("pushes reported %v", f.hook.codes())
	}
}
