package state

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statepb"
	"github.com/openvandra/keywire/go/internal/stateshared"
)

var (
	kvCol     = Collection{Name: "kv", Mode: Shared, Participants: Admitted}
	secretCol = Collection{Name: "secret", Mode: Shared}
)

func sharedState(t *testing.T, cols ...Collection) *State {
	t.Helper()
	if len(cols) == 0 {
		cols = []Collection{kvCol}
	}
	return openState(t, Options{Collections: cols, Debounce: time.Millisecond})
}

// value is id's value in collection, "" if it has none.
func value(s *State, collection, id string) string {
	r, ok, err := s.Get(context.Background(), collection, id)
	if err != nil || !ok {
		return ""
	}
	return string(r.Data)
}

func waitValue(t *testing.T, s *State, collection, id, want string) {
	t.Helper()
	waitFor(t, func() bool { return value(s, collection, id) == want })
}

// A member's write reaches a Node and, through it, another; a Node's
// reaches the member; and two writes of one id settle on the same value.
func TestSharedSyncAcrossTheNetwork(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	ak, bk, mk := w.owner("A"), w.owner("B"), w.member("Phone")
	as, bs, ms := sharedState(t), sharedState(t), sharedState(t)
	a, b, m := w.start(ak, as), w.start(bk, bs), w.start(mk, ms)
	connect(t, b, a)
	connect(t, m, a)
	put(t, ms, "kv", "theme", "dark")
	waitValue(t, bs, "kv", "theme", "dark")
	put(t, bs, "kv", "volume", "7")
	waitValue(t, ms, "kv", "volume", "7")
	if r, _, _ := ms.Get(t.Context(), "kv", "theme"); r.Stamp.Writer != mk.Public {
		t.Fatalf("writer %x", r.Stamp.Writer)
	}
	put(t, as, "kv", "color", "red")
	put(t, ms, "kv", "color", "blue")
	waitFor(t, func() bool {
		x, y, z := value(as, "kv", "color"), value(bs, "kv", "color"), value(ms, "kv", "color")
		return x != "" && x == y && y == z
	})
	del(t, bs, "kv", "theme")
	waitFor(t, func() bool { return value(ms, "kv", "theme") == "" && value(as, "kv", "theme") == "" })
}

func TestSharedWritesAndLimits(t *testing.T) {
	st := openState(t, Options{Collections: []Collection{{Name: "kv", Mode: Shared, Participants: Admitted, Shared: SharedLimits{MaxID: 4, MaxValue: 4, MaxEntries: 2, MaxBytes: 9}}}})
	w := newWorld(t)
	w.start(w.owner("A"), st)
	for _, c := range []struct{ id, data string }{{"", "x"}, {"toolong", "x"}, {"a", "12345"}, {"a\tb", "x"}} {
		if err := st.Update(t.Context(), func(tx Tx) error { return tx.Put("kv", c.id, []byte(c.data)) }); err == nil {
			t.Errorf("%q=%q taken", c.id, c.data)
		}
	}
	put(t, st, "kv", "a", "1234", "b", "1")
	if err := st.Update(t.Context(), func(tx Tx) error { return tx.Put("kv", "c", nil) }); !errors.Is(err, ErrFull) {
		t.Fatalf("past MaxEntries: %v", err)
	}
	if err := st.Update(t.Context(), func(tx Tx) error { return tx.Put("kv", "b", []byte("1234")) }); !errors.Is(err, ErrFull) {
		t.Fatalf("past MaxBytes: %v", err)
	}
	// A deletion keeps its id as a tombstone, which counts.
	del(t, st, "kv", "b")
	if err := st.Update(t.Context(), func(tx Tx) error { return tx.Put("kv", "c", nil) }); !errors.Is(err, ErrFull) {
		t.Fatalf("a tombstone not counted: %v", err)
	}
	// Writes win over every row held: a write after another of the same
	// id replaces it.
	put(t, st, "kv", "a", "2")
	put(t, st, "kv", "a", "3")
	if v := value(st, "kv", "a"); v != "3" {
		t.Fatalf("a = %q", v)
	}
}

// Allow refuses a device's own writes, and may read the State.
func TestSharedAllowMayReadTheState(t *testing.T) {
	var st *State
	col := kvCol
	col.Allow = func(_ keywire.Key, id string) bool {
		_, _, _ = st.Get(context.Background(), "kv", "x")
		return id != "locked"
	}
	st = openState(t, Options{Collections: []Collection{col}})
	w := newWorld(t)
	w.start(w.owner("A"), st)
	if err := st.Update(t.Context(), func(tx Tx) error { return tx.Put("kv", "locked", nil) }); !errors.Is(err, ErrForbidden) {
		t.Fatalf("got %v", err)
	}
	put(t, st, "kv", "open", "1")
}

// A store holding more of a collection than its limits take fails New.
func TestSharedOpenKeepsAndRefuses(t *testing.T) {
	store := memStore(t)
	w := newWorld(t)
	ak := w.owner("A")
	big := openState(t, Options{Store: store, Collections: []Collection{kvCol}})
	w.start(ak, big)
	put(t, big, "kv", "a", "1", "b", "2")
	_ = big.Close()
	kept := openState(t, Options{Store: store, Collections: []Collection{kvCol}})
	w.start(ak, kept)
	if value(kept, "kv", "b") != "2" {
		t.Fatal("rows not kept")
	}
	_ = kept.Close()
	small := openState(t, Options{Store: store, Collections: []Collection{{Name: "kv", Mode: Shared, Participants: Admitted, Shared: SharedLimits{MaxEntries: 1}}}})
	_, err := keywire.New(keywire.Config{App: testApp, Network: testNetwork, Keypair: ak, Signer: w.signerOf(ak), Roster: w.roster, Extensions: []keywire.Extension{small.Extension()}})
	if !errors.Is(err, ErrFull) {
		t.Fatalf("New: %v", err)
	}
	if err := small.Update(t.Context(), func(Tx) error { return nil }); !errors.Is(err, ErrStopped) {
		t.Fatalf("after a failed attach: %v", err)
	}
}

func TestSharedSyncsALargeValue(t *testing.T) {
	col := Collection{Name: "kv", Mode: Shared, Participants: Admitted, Shared: SharedLimits{MaxValue: 512 << 10, MaxBytes: 1 << 20}}
	w := newWorld(t)
	as, bs := sharedState(t, col), sharedState(t, col)
	a, b := w.start(w.owner("A"), as), w.start(w.owner("B"), bs)
	big := strings.Repeat("v", 512<<10)
	put(t, as, "kv", "big", big, "small", "s")
	connect(t, b, a)
	waitValue(t, bs, "kv", "big", big)
	waitValue(t, bs, "kv", "small", "s")
}

// A device keeps its own bounds: entries past them, from a peer with
// larger limits, are refused, and the exchange fails.
func TestSharedAsymmetricLimitsKeepOwnBounds(t *testing.T) {
	w := newWorld(t)
	as := sharedState(t, Collection{Name: "kv", Mode: Shared, Participants: Admitted, Shared: SharedLimits{MaxValue: 1024}})
	bs := sharedState(t, Collection{Name: "kv", Mode: Shared, Participants: Admitted, Shared: SharedLimits{MaxValue: 8}})
	a, b := w.start(w.owner("A"), as), w.start(w.owner("B"), bs)
	put(t, as, "kv", "big", strings.Repeat("v", 1000), "small", "s")
	put(t, bs, "kv", "b", "1")
	connect(t, b, a)
	// What b's limits take syncs; what they refuse it leaves.
	waitValue(t, bs, "kv", "small", "s")
	waitValue(t, as, "kv", "b", "1")
	if value(bs, "kv", "big") != "" {
		t.Fatal("an entry past the limits taken")
	}
}

func TestSharedReopenKeepsEntries(t *testing.T) {
	w := newWorld(t)
	ak := w.owner("A")
	ms := memStore(t)
	st := openState(t, Options{Store: ms, Collections: []Collection{kvCol}})
	n := w.start(ak, st)
	put(t, st, "kv", "a", "1")
	del(t, st, "kv", "a")
	put(t, st, "kv", "b", "2")
	_ = st.Close()
	_ = n.net.Close()
	again := openState(t, Options{Store: ms, Collections: []Collection{kvCol}})
	w.start(ak, again)
	if value(again, "kv", "b") != "2" || value(again, "kv", "a") != "" {
		t.Fatal("not kept")
	}
	// The tombstone is kept too: a write of a after is later.
	put(t, again, "kv", "a", "3")
	if value(again, "kv", "a") != "3" {
		t.Fatal("a write after the tombstone lost")
	}
}

// Rows kept stay kept however the clock moved, back included.
func TestSharedOpenKeepsEntriesAfterTheClockStepsBack(t *testing.T) {
	store := memStore(t)
	w := newWorld(t)
	ak := w.owner("A")
	future := time.Now().Add(48 * time.Hour)
	st := openState(t, Options{Store: store, Collections: []Collection{kvCol}, Now: func() time.Time { return future }})
	w.start(ak, st)
	put(t, st, "kv", "a", "1")
	_ = st.Close()
	again := openState(t, Options{Store: store, Collections: []Collection{kvCol}})
	w.start(ak, again)
	if value(again, "kv", "a") != "1" {
		t.Fatal("a row from the future dropped")
	}
	put(t, again, "kv", "a", "2")
	if value(again, "kv", "a") != "2" {
		t.Fatal("a later write lost to the future")
	}
}

func TestSharedServiceIsTheApplications(t *testing.T) {
	w := newWorld(t)
	opts := func() Options {
		return Options{Service: 20, Collections: []Collection{kvCol}, Debounce: time.Millisecond}
	}
	as, bs := openState(t, opts()), openState(t, opts())
	a, b := w.start(w.owner("A"), as), w.start(w.owner("B"), bs)
	put(t, as, "kv", "a", "1")
	connect(t, b, a)
	waitValue(t, bs, "kv", "a", "1")
}

// An Owners collection syncs between owners only: a member never holds it.
func TestOwnersCollectionStaysOffMembers(t *testing.T) {
	w := newWorld(t)
	ak, bk, mk := w.owner("A"), w.owner("B"), w.member("Phone")
	as, bs, ms := sharedState(t, kvCol, secretCol), sharedState(t, kvCol, secretCol), sharedState(t, kvCol, secretCol)
	a, b, m := w.start(ak, as), w.start(bk, bs), w.start(mk, ms)
	put(t, as, "secret", "key", "s")
	put(t, as, "kv", "x", "1")
	connect(t, b, a)
	connect(t, m, a)
	waitValue(t, bs, "secret", "key", "s")
	waitValue(t, ms, "kv", "x", "1")
	if _, _, err := ms.Get(t.Context(), "secret", "key"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a member reads an Owners collection: %v", err)
	}
	// MemberWriteToOwnersForbidden.
	if err := ms.Update(t.Context(), func(tx Tx) error { return tx.Put("secret", "k", nil) }); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a member writes it: %v", err)
	}
}

// A member that sends entries of an Owners collection, or another
// writer's, has them refused.
func TestMemberEntriesForOwnersCollectionRefused(t *testing.T) {
	w := newWorld(t)
	ak, mk := w.owner("A"), w.member("Phone")
	as := sharedState(t, kvCol, secretCol)
	a := w.start(ak, as)
	m := w.start(mk, openState(t, Options{}))
	connect(t, m, a)
	entry := func(id string, writer keywire.Key) *statepb.SharedEntry {
		return &statepb.SharedEntry{Id: id, Value: []byte("v"), TimeMs: uint64(time.Now().UnixMilli()), Writer: writer[:]}
	}
	// The member opens with both collections; only kv is in the
	// intersection.
	x := raw(t, m, a, &statepb.Envelope{Version: 1, Body: &statepb.Envelope_SyncOpen{SyncOpen: emptySummary("kv", "secret")}})
	env, _, err := x.r.Read()
	if err != nil || len(env.GetSyncSummary().GetCollections()) != 1 || env.GetSyncSummary().GetCollections()[0].GetCollection() != "kv" {
		t.Fatalf("summary %v %v", env, err)
	}
	// An entry another wrote is dropped, the member's own is taken.
	_ = x.w.Write(&statepb.Envelope{Body: &statepb.Envelope_SyncBatch{SyncBatch: &statepb.SyncBatch{Collection: "kv", Entries: []*statepb.SharedEntry{entry("a", ak.Public), entry("b", mk.Public)}}}})
	_ = x.w.Write(&statepb.Envelope{Body: &statepb.Envelope_SyncBatch{SyncBatch: &statepb.SyncBatch{Collection: "secret", Entries: []*statepb.SharedEntry{entry("c", mk.Public)}}}})
	if code := resetCode(t, x); code != codeInvalid {
		t.Fatalf("a batch of a collection not in the intersection: reset %d", code)
	}
	if value(as, "kv", "b") != "v" || value(as, "kv", "a") != "" || value(as, "secret", "c") != "" {
		t.Fatalf("kv a %q b %q, secret c %q", value(as, "kv", "a"), value(as, "kv", "b"), value(as, "secret", "c"))
	}
}

func emptySummary(names ...string) *statepb.SyncSummary {
	m := &statepb.SyncSummary{}
	empty := stateshared.NewIndex("x").Digests()
	for _, n := range names {
		cd := &statepb.CollectionDigests{Collection: n}
		for b := range empty {
			cd.Buckets = append(cd.Buckets, empty[b][:])
		}
		m.Collections = append(m.Collections, cd)
	}
	return m
}

// Devices declaring different collections sync those both declare.
func TestDisjointDeclarationsSyncTheIntersection(t *testing.T) {
	w := newWorld(t)
	one := Collection{Name: "one", Mode: Shared}
	two := Collection{Name: "two", Mode: Shared}
	as, bs := sharedState(t, one, kvCol), sharedState(t, two, kvCol)
	a, b := w.start(w.owner("A"), as), w.start(w.owner("B"), bs)
	put(t, as, "one", "a", "1")
	put(t, as, "kv", "a", "1")
	put(t, bs, "two", "b", "2")
	connect(t, b, a)
	waitValue(t, bs, "kv", "a", "1")
	waitValue(t, bs, "two", "b", "2")
}

// An empty intersection is an exchange of empty summaries.
func TestEmptyIntersection(t *testing.T) {
	w := newWorld(t)
	ak, mk := w.owner("A"), w.member("Phone")
	a := w.start(ak, sharedState(t, kvCol))
	m := w.start(mk, openState(t, Options{}))
	connect(t, m, a)
	x := raw(t, m, a, &statepb.Envelope{Version: 1, Body: &statepb.Envelope_SyncOpen{SyncOpen: emptySummary("other")}})
	env, _, err := x.r.Read()
	if err != nil || env.GetSyncSummary() == nil || len(env.GetSyncSummary().GetCollections()) != 0 {
		t.Fatalf("summary %v %v", env, err)
	}
	_ = x.st.CloseWrite()
	if _, _, err := x.r.Read(); err == nil {
		t.Fatal("a batch after an empty summary")
	}
}

// The responder's summary comes before any batch, and entries ascend.
func TestSummaryBeforeBatches(t *testing.T) {
	w := newWorld(t)
	ak, mk := w.owner("A"), w.member("Phone")
	as := sharedState(t)
	a := w.start(ak, as)
	put(t, as, "kv", "b", "1", "a", "1", "é", "1", "z", "1")
	m := w.start(mk, openState(t, Options{}))
	connect(t, m, a)
	x := raw(t, m, a, &statepb.Envelope{Version: 1, Body: &statepb.Envelope_SyncOpen{SyncOpen: emptySummary("kv")}})
	env, _, err := x.r.Read()
	if err != nil || env.GetSyncSummary() == nil || env.GetVersion() != 1 {
		t.Fatalf("first %v %v", env, err)
	}
	var ids []string
	for {
		env, _, err := x.r.Read()
		if err != nil {
			break
		}
		for _, e := range env.GetSyncBatch().GetEntries() {
			ids = append(ids, e.GetId())
		}
	}
	// UnicodeIdsOrderedByBytes.
	if strings.Join(ids, ",") != "a,b,z,é" {
		t.Fatalf("ids %v", ids)
	}
}

// Ids out of order, a second summary, a batch past its bounds: each
// breaks the protocol.
func TestSharedExchangeRefusals(t *testing.T) {
	w := newWorld(t)
	ak, mk := w.owner("A"), w.member("Phone")
	as := sharedState(t)
	a := w.start(ak, as)
	m := w.start(mk, openState(t, Options{}))
	connect(t, m, a)
	now := uint64(time.Now().UnixMilli())
	e := func(id string) *statepb.SharedEntry {
		return &statepb.SharedEntry{Id: id, TimeMs: now, Writer: mk.Public[:], Value: []byte("v")}
	}
	for why, msgs := range map[string][]*statepb.Envelope{
		"ids out of order": {{Body: &statepb.Envelope_SyncBatch{SyncBatch: &statepb.SyncBatch{Collection: "kv", Entries: []*statepb.SharedEntry{e("b"), e("a")}}}}},
		"ids across batches out of order": {
			{Body: &statepb.Envelope_SyncBatch{SyncBatch: &statepb.SyncBatch{Collection: "kv", Entries: []*statepb.SharedEntry{e("b")}}}},
			{Body: &statepb.Envelope_SyncBatch{SyncBatch: &statepb.SyncBatch{Collection: "kv", Entries: []*statepb.SharedEntry{e("a")}}}},
		},
		"a second summary": {{Body: &statepb.Envelope_SyncSummary{SyncSummary: emptySummary("kv")}}},
		"an empty batch":   {{Body: &statepb.Envelope_SyncBatch{SyncBatch: &statepb.SyncBatch{Collection: "kv"}}}},
		"a deletion with a value": {{Body: &statepb.Envelope_SyncBatch{SyncBatch: &statepb.SyncBatch{Collection: "kv", Entries: []*statepb.SharedEntry{
			{Id: "x", TimeMs: now, Writer: mk.Public[:], Value: []byte("v"), Deleted: true}}}}}},
		"a writer of 31 bytes": {{Body: &statepb.Envelope_SyncBatch{SyncBatch: &statepb.SyncBatch{Collection: "kv", Entries: []*statepb.SharedEntry{
			{Id: "x", TimeMs: now, Writer: mk.Public[:31]}}}}}},
	} {
		x := raw(t, m, a, &statepb.Envelope{Version: 1, Body: &statepb.Envelope_SyncOpen{SyncOpen: emptySummary("kv")}})
		if _, _, err := x.r.Read(); err != nil {
			t.Fatal(err)
		}
		for _, msg := range msgs {
			_ = x.w.Write(msg)
		}
		if code := resetCode(t, x); code != codeInvalid {
			t.Errorf("%s: reset %d", why, code)
		}
	}
	// PartialExchangeKeepsMerged: the first batch merged before the bad
	// one.
	if value(as, "kv", "b") != "v" {
		t.Fatal("a merged batch was lost")
	}
}

// A summary naming collections out of order, or one the opener did not
// name, breaks the protocol; the responder side refuses the former too.
func TestUnorderedSummaryResets(t *testing.T) {
	w := newWorld(t)
	ak, mk := w.owner("A"), w.member("Phone")
	a := w.start(ak, sharedState(t))
	m := w.start(mk, openState(t, Options{}))
	connect(t, m, a)
	x := raw(t, m, a, &statepb.Envelope{Version: 1, Body: &statepb.Envelope_SyncOpen{SyncOpen: emptySummary("kv", "a")}})
	if code := resetCode(t, x); code != codeInvalid {
		t.Fatalf("reset %d", code)
	}
}

// A device's own role decides what it keeps: an owner removed from the
// roster drops its shared collections at once, connected or not, and
// writes nothing that replicates. (The roster revokes a removed owner's
// key, so it is not admitted again under it: the rule that keeps an
// Admitted collection on an owner made a member is checked by
// TestOwnerMemberOwnerDiscards.)
func TestDemotedOwnerDropsOwnersCollections(t *testing.T) {
	w := newWorld(t)
	ak, bk := w.owner("A"), w.owner("B")
	bs := sharedState(t, kvCol, secretCol)
	w.start(ak, sharedState(t, kvCol, secretCol))
	w.start(bk, bs)
	put(t, bs, "secret", "key", "s")
	put(t, bs, "kv", "x", "1")
	watch, err := bs.Watch(testCtx(t), "secret", nil)
	if err != nil {
		t.Fatal(err)
	}
	var m mirror
	m.sync(t, watch)
	// DemotedOfflineDiscards: B is connected to no one.
	signer, _ := signers.Load(bk.Public)
	if err := w.roster.RemoveOwner(testSigner, signer.(keywire.Signer).Public()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		_, _, err := bs.Get(t.Context(), "secret", "key")
		return errors.Is(err, ErrForbidden)
	})
	// DiscardWakesWatchers: the watcher learns the rows are gone.
	if b := next(t, watch); !b.Reset || len(b.Rows) != 0 {
		t.Fatalf("watcher %+v", b)
	}
	// DiscardWritesNoTombstones: nothing of it is left in the store.
	waitFor(t, func() bool {
		p, _ := bs.store.ReadRows(t.Context(), "secret", 0, 10, 100)
		return len(p.Rows) == 0 && p.Floor > 0
	})
	if _, _, err := bs.Get(t.Context(), "kv", "x"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("an Admitted collection kept: %v", err)
	}
}

// A State whose role forbids a collection its store holds discards it
// before loading.
func TestMemberOpensWithoutOwnersRows(t *testing.T) {
	store := memStore(t)
	if err := store.Update(t.Context(), func(tx StoreTx) error {
		_, err := tx.Put("secret", Row{ID: "key", Data: []byte("s"), Stamp: Stamp{TimeMs: 1, Writer: keywire.Key{1}}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	w := newWorld(t)
	_ = w.owner("A")
	st := openState(t, Options{Store: store, Collections: []Collection{secretCol}})
	// SharedClosedUntilAttach.
	if _, _, err := st.Get(t.Context(), "secret", "key"); !errors.Is(err, ErrNotReady) {
		t.Fatalf("before attach: %v", err)
	}
	w.start(w.member("Phone"), st)
	if p, _ := store.ReadRows(t.Context(), "secret", 0, 10, 100); len(p.Rows) != 0 {
		t.Fatal("the rows were kept")
	}
	if _, _, err := st.Get(t.Context(), "secret", "key"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("after attach: %v", err)
	}
}

// GoReadyWhenNewReturns, SecondAttachFails, FeedEndStopsState.
func TestAttachLifecycle(t *testing.T) {
	w := newWorld(t)
	ak := w.owner("A")
	st := sharedState(t)
	d := w.start(ak, st)
	put(t, st, "kv", "a", "1")
	if _, err := keywire.New(keywire.Config{App: testApp, Network: testNetwork, Keypair: ak, Signer: w.signerOf(ak), Roster: w.roster, Extensions: []keywire.Extension{st.Extension()}}); err == nil {
		t.Fatal("a second attach")
	}
	_ = d.net.Close()
	waitFor(t, func() bool { return errors.Is(st.Update(t.Context(), func(Tx) error { return nil }), ErrStopped) })
}

// The validation rule: a replica validated at a generation stays only if
// the role allows it and was held since no later.
func TestOwnerMemberOwnerDiscards(t *testing.T) {
	d := &collDecl{Collection: secretCol}
	for _, c := range []struct {
		rs   keywire.RoleState
		g    uint64
		want bool
	}{
		{keywire.RoleState{Role: keywire.RoleOwner, Generation: 1, OwnerSince: 1, AdmittedSince: 1}, 1, true},
		// Demoted and promoted again between two looks.
		{keywire.RoleState{Role: keywire.RoleOwner, Generation: 3, OwnerSince: 3, AdmittedSince: 1}, 1, false},
		{keywire.RoleState{Role: keywire.RoleMember, Generation: 2, OwnerSince: 1, AdmittedSince: 1}, 1, false},
		{keywire.RoleState{Role: keywire.RoleNone, Generation: 1}, 1, false},
	} {
		if got := allowed(d, c.rs, c.g); got != c.want {
			t.Errorf("%+v at %d: %v", c.rs, c.g, got)
		}
	}
	a := &collDecl{Collection: kvCol}
	if !allowed(a, keywire.RoleState{Role: keywire.RoleMember, Generation: 2, OwnerSince: 1, AdmittedSince: 1}, 1) {
		t.Error("an owner made a member lost an Admitted collection")
	}
	if allowed(a, keywire.RoleState{Role: keywire.RoleMember, Generation: 3, AdmittedSince: 3}, 1) {
		t.Error("a member removed and admitted again kept one")
	}
}

// discardFailStore fails every Discard.
type discardFailStore struct {
	Store
	fail atomic.Bool
}

func (s *discardFailStore) Update(ctx context.Context, fn func(StoreTx) error) error {
	return s.Store.Update(ctx, func(tx StoreTx) error { return fn(&discardFailTx{tx, s}) })
}

type discardFailTx struct {
	StoreTx
	s *discardFailStore
}

func (t *discardFailTx) Discard(c string) error {
	if t.s.fail.Load() {
		return errors.New("discard failed")
	}
	return t.StoreTx.Discard(c)
}

func TestFailedDiscardStopsState(t *testing.T) {
	w := newWorld(t)
	_ = w.owner("A")
	bk := w.owner("B")
	store := &discardFailStore{Store: memStore(t)}
	st := openState(t, Options{Store: store, Collections: []Collection{secretCol}})
	w.start(bk, st)
	put(t, st, "secret", "k", "v")
	store.fail.Store(true)
	signer, _ := signers.Load(bk.Public)
	if err := w.roster.RemoveOwner(testSigner, signer.(keywire.Signer).Public()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return errors.Is(st.Update(t.Context(), func(Tx) error { return nil }), ErrStopped) })
	if _, _, err := st.Get(t.Context(), "secret", "k"); err == nil {
		t.Fatal("the replica is readable")
	}
}

// Shared Watch is synced on an owner at once, on a member once an
// exchange with an owner completed.
func TestSharedSyncedFlag(t *testing.T) {
	w := newWorld(t)
	ak, mk := w.owner("A"), w.member("Phone")
	as, ms := sharedState(t), sharedState(t)
	a, m := w.start(ak, as), w.start(mk, ms)
	put(t, as, "kv", "a", "1")
	aw, _ := as.Watch(testCtx(t), "kv", nil)
	if b := next(t, aw); !b.Synced {
		t.Fatalf("an owner not synced: %+v", b)
	}
	mw, _ := ms.Watch(testCtx(t), "kv", nil)
	var mm mirror
	mm.apply(next(t, mw))
	if mm.synced {
		t.Fatal("a member synced before any exchange")
	}
	connect(t, m, a)
	mm.sync(t, mw)
	if mm.rows["a"] != "1" {
		t.Fatalf("rows %v", mm.rows)
	}
}

// A deletion received for an id never held survives a reopen, so an older
// write of that id arriving afterwards is refused.
func TestReceivedTombstoneOfUnseenIdSurvivesReopen(t *testing.T) {
	w := newWorld(t)
	ak := w.owner("A")
	writer := w.owner("B").Public
	now := uint64(time.Now().UnixMilli())
	ms := memStore(t)
	st := openState(t, Options{Store: ms, Collections: []Collection{kvCol}})
	n := w.start(ak, st)
	tomb := stateshared.Entry{ID: "x", Deleted: true, TimeMs: now, Writer: [32]byte(writer)}
	if err := st.merge(testCtx(t), ownerLink{}, st.shared["kv"].decl, []stateshared.Entry{tomb}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	_ = n.net.Close()
	again := openState(t, Options{Store: ms, Collections: []Collection{kvCol}})
	w.start(ak, again)
	older := stateshared.Entry{ID: "x", Value: []byte("old"), TimeMs: now - 1, Writer: [32]byte(writer)}
	if err := again.merge(testCtx(t), ownerLink{}, again.shared["kv"].decl, []stateshared.Entry{older}); err != nil {
		t.Fatal(err)
	}
	if v := value(again, "kv", "x"); v != "" {
		t.Fatalf("an older write took the place of a kept deletion: %q", v)
	}
}

// A tombstone that lapses but is replaced before the purge runs is not
// purged: neither a live row (which must stay readable) nor a newer
// deletion (which must keep refusing older writes).
func TestPurgeSkipsReplacedTombstones(t *testing.T) {
	col := kvCol
	col.Shared.Retention = time.Hour
	var clock atomic.Int64
	clock.Store(time.Now().UnixMilli())
	now := func() time.Time { return time.UnixMilli(clock.Load()) }
	w := newWorld(t)
	ak := w.owner("A")
	st := openState(t, Options{Collections: []Collection{col}, Now: now})
	w.start(ak, st)
	put(t, st, "kv", "a", "1", "b", "1")
	del(t, st, "kv", "a", "b")
	clock.Add(int64(2 * time.Hour / time.Millisecond))
	testHookPurge = func() {
		testHookPurge = nil
		put(t, st, "kv", "a", "2", "b", "2")
		del(t, st, "kv", "b")
	}
	t.Cleanup(func() { testHookPurge = nil })
	if err := st.purgeLapsed(testCtx(t), []string{"kv"}); err != nil {
		t.Fatal(err)
	}
	if v := value(st, "kv", "a"); v != "2" {
		t.Fatalf("a live row purged from the index: %q", v)
	}
	// b's newer deletion still refuses a write older than it.
	older := stateshared.Entry{ID: "b", Value: []byte("old"), TimeMs: uint64(clock.Load() - 1), Writer: [32]byte(w.owner("B").Public)}
	if err := st.merge(testCtx(t), ownerLink{}, st.shared["kv"].decl, []stateshared.Entry{older}); err != nil {
		t.Fatal(err)
	}
	if v := value(st, "kv", "b"); v != "" {
		t.Fatalf("an unexpired deletion purged: %q", v)
	}
}

// ownerLink stands in for a connection to an owner, for merges a test
// makes directly.
type ownerLink struct{}

func (ownerLink) Admitted() (keywire.Role, keywire.Role, bool) {
	return keywire.RoleOwner, keywire.RoleOwner, true
}
func (ownerLink) Peer() keywire.Peer { return keywire.Peer{} }

// switchLink is a connection whose roles a test changes.
type switchLink struct{ remote atomic.Int32 }

func (l *switchLink) Admitted() (keywire.Role, keywire.Role, bool) {
	r := keywire.Role(l.remote.Load())
	return keywire.RoleOwner, r, r != keywire.RoleNone
}
func (l *switchLink) Peer() keywire.Peer { return keywire.Peer{} }

// A batch from an owner that waits behind another write is judged by the
// roles when it commits: the peer lost its standing meanwhile, so nothing
// of it is taken.
func TestQueuedBatchRecheckedAfterDemotion(t *testing.T) {
	w := newWorld(t)
	st := sharedState(t)
	w.start(w.owner("A"), st)
	link := &switchLink{}
	link.remote.Store(int32(keywire.RoleOwner))
	e := stateshared.Entry{ID: "x", Value: []byte("v"), TimeMs: uint64(time.Now().UnixMilli()), Writer: [32]byte{7}}
	st.update.Lock()
	merged := make(chan error, 1)
	go func() { merged <- st.merge(context.Background(), link, st.shared["kv"].decl, []stateshared.Entry{e}) }()
	time.Sleep(20 * time.Millisecond)
	link.remote.Store(int32(keywire.RoleMember))
	st.update.Unlock()
	if err := wait(t, merged); err != nil {
		t.Fatal(err)
	}
	if v := value(st, "kv", "x"); v != "" {
		t.Fatalf("a demoted peer's relayed entry taken: %q", v)
	}
	link.remote.Store(int32(keywire.RoleNone))
	if err := st.merge(testCtx(t), link, st.shared["kv"].decl, []stateshared.Entry{e}); !errors.Is(err, errSync) {
		t.Fatalf("a removed peer's batch: %v", err)
	}
}
