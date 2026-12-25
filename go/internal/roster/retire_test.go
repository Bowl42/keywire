package roster

import (
	"bytes"
	"crypto/sha256"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/openvandra/keywire/go/internal/wirepb"
)

// retireFixture is a Network of genesis a with owners b and c it added,
// and d, an owner a stolen genesis key adds.
type retireFixture struct {
	a, b, c, d, phone identity
	network           [32]byte
	genesis           []byte
	ab, ac, ad        []byte
}

func newRetireFixture(t testing.TB) retireFixture {
	f := retireFixture{a: device("node-a"), b: device("node-b"), c: device("node-c"), d: device("node-d"), phone: device("phone-1")}
	f.network = NetworkID(f.a.pub)
	f.genesis = signed(t, f.a, f.network, payload(addKind, 1, f.a))
	f.ab = signed(t, f.a, f.network, payload(addKind, 2, f.b))
	f.ac = signed(t, f.a, f.network, payload(addKind, 3, f.c))
	f.ad = signed(t, f.a, f.network, payload(addKind, 4, f.d))
	return f
}

func (f retireFixture) env(t testing.TB, signer identity, kind wirepb.RecordKind, seq uint64, subject identity) []byte {
	return signed(t, signer, f.network, payload(kind, seq, subject))
}

func ownerKeys(s *State) [][32]byte {
	var keys [][32]byte
	for _, o := range s.Owners() {
		keys = append(keys, o.SigningKey)
	}
	return keys
}

func wantOwners(t *testing.T, s *State, want ...identity) {
	t.Helper()
	keys := make([][32]byte, 0, len(want))
	for _, w := range want {
		keys = append(keys, w.pub)
	}
	slices.SortFunc(keys, func(x, y [32]byte) int { return bytes.Compare(x[:], y[:]) })
	if got := ownerKeys(s); !slices.Equal(got, keys) {
		t.Fatalf("owners %x, want %x", got, keys)
	}
	if s.Orphaned() != (len(want) == 0) {
		t.Fatalf("orphaned %v with %d owners", s.Orphaned(), len(want))
	}
}

// A stolen genesis key cannot take a retired Network back, alone or
// through an owner it adds, in one batch or many.
func TestRetireStolenGenesis(t *testing.T) {
	f := newRetireFixture(t)
	s := New(f.network)
	applyOK(t, s, testNow, f.genesis, f.ab, f.ac, retire(t, f.b, f.a, f.network, 10, f.ab, f.ac))
	wantOwners(t, s, f.b, f.c)
	// The stolen key adds d, which retires the genesis pinning only its
	// own owner-add, with an id below b's.
	var evil []byte
	for seq := uint64(11); ; seq++ {
		evil = retire(t, f.d, f.a, f.network, seq, f.ad)
		low := sha256.Sum256(evil)
		high := sha256.Sum256(retire(t, f.b, f.a, f.network, 10, f.ab, f.ac))
		if bytes.Compare(low[:], high[:]) < 0 {
			break
		}
	}
	applyOK(t, s, testNow, f.ad, evil)
	wantOwners(t, s)
	if !s.Retired() {
		t.Fatal("not retired")
	}
	// Nothing the genesis key signs brings it back.
	applyOK(t, s, testNow, f.env(t, f.a, addKind, 20, f.a), f.env(t, f.a, memberKind, 21, f.phone))
	wantOwners(t, s)
	if _, _, ok := s.Admit(f.phone.noise, testNow); ok {
		t.Fatal("a member of the retired genesis admitted")
	}
	if _, _, ok := s.Admit(f.a.noise, testNow); ok {
		t.Fatal("the retired genesis admitted")
	}
}

// An owner that retired the genesis and was then removed cannot use a
// second genesis-retire, however it is ordered against its first, to make
// an unpinned owner of the genesis an owner.
func TestRetireEquivocation(t *testing.T) {
	f := newRetireFixture(t)
	first := retire(t, f.b, f.a, f.network, 10, f.ab, f.ac)
	removeB := f.env(t, f.c, removeKind, 11, f.b)
	firstID := sha256.Sum256(first)
	var lower, higher []byte
	for seq := uint64(12); lower == nil || higher == nil; seq++ {
		env := retire(t, f.b, f.a, f.network, seq, f.ad)
		id := sha256.Sum256(env)
		if bytes.Compare(id[:], firstID[:]) < 0 {
			if lower == nil {
				lower = env
			}
		} else if higher == nil {
			higher = env
		}
	}
	// Two more below the first, to push it out of what is retained.
	var pushers [][]byte
	for seq := uint64(100); len(pushers) < 2; seq++ {
		env := retire(t, f.b, f.a, f.network, seq, f.ad)
		id := sha256.Sum256(env)
		if bytes.Compare(id[:], firstID[:]) < 0 {
			pushers = append(pushers, env)
		}
	}
	for name, later := range map[string][][]byte{"higher-seq": {higher}, "lower-id": {lower}, "pushed-out": pushers} {
		t.Run(name, func(t *testing.T) {
			s := New(f.network)
			applyOK(t, s, testNow, f.genesis, f.ab, f.ac, f.ad, first, removeB)
			wantOwners(t, s, f.c)
			applyOK(t, s, testNow, later...)
			wantOwners(t, s)
			retires := 0
			for _, r := range s.records {
				if r.p.Kind == retireKind {
					retires++
				}
			}
			if retires != 2 {
				t.Fatalf("%d genesis-retires retained", retires)
			}
			// However it arrives, the same.
			all := append([][]byte{f.genesis, f.ab, f.ac, f.ad, first, removeB}, later...)
			one := New(f.network)
			applyOK(t, one, testNow, all...)
			if !slices.EqualFunc(one.Records(), s.Records(), bytes.Equal) {
				t.Fatal("one batch differs")
			}
		})
	}
}

// Removed owners, before or after retirement, gain nothing: not by
// retiring the genesis, by pinning garbage, nor by back-dated removals.
func TestRetireRemovedOwners(t *testing.T) {
	f := newRetireFixture(t)
	t.Run("removed-by-genesis-retires", func(t *testing.T) {
		s := New(f.network)
		applyOK(t, s, testNow, f.genesis, f.ab, f.ac, f.env(t, f.a, removeKind, 5, f.c))
		applyOK(t, s, testNow, retire(t, f.c, f.a, f.network, 10, f.ac))
		wantOwners(t, s)
	})
	t.Run("garbage-pins", func(t *testing.T) {
		s := New(f.network)
		applyOK(t, s, testNow, f.genesis, f.ab, f.ac, retire(t, f.b, f.a, f.network, 10, f.ab, f.ac))
		p := payload(retireKind, 11, f.a)
		p.PinnedOwnerAdds = [][]byte{make([]byte, 32)}
		applyOK(t, s, testNow, signed(t, f.c, f.network, p))
		wantOwners(t, s)
	})
	t.Run("back-dated-removals", func(t *testing.T) {
		s := New(f.network)
		applyOK(t, s, testNow, f.genesis, f.ab, f.ac, f.ad, f.env(t, f.a, removeKind, 5, f.d), retire(t, f.b, f.a, f.network, 10, f.ab, f.ac))
		applyOK(t, s, testNow, signed(t, f.d, f.network, &wirepb.RecordPayload{Kind: removeKind, Seq: 1, SubjectSigningKey: f.b.pub[:]}),
			signed(t, f.d, f.network, &wirepb.RecordPayload{Kind: removeKind, Seq: 2, SubjectSigningKey: f.c.pub[:]}))
		wantOwners(t, s)
	})
}

// Retirement keeps every ever-owner what it was: a stored roster restores
// whole, and the revokes and owner-adds of owners removed before it keep
// their effect.
func TestRetireRestore(t *testing.T) {
	f := newRetireFixture(t)
	s := New(f.network)
	// c was added by a, then removed; it revoked a phone, and b gave c's
	// Noise key a member record.
	applyOK(t, s, testNow, f.genesis, f.ab, f.ac, f.env(t, f.c, revokeKind, 5, f.phone), f.env(t, f.b, memberKind, 6, f.phone), f.env(t, f.b, memberKind, 7, f.c), f.env(t, f.a, removeKind, 8, f.c))
	grants, err := s.RetireGrants(f.b.pub, testNow)
	if err != nil {
		t.Fatal(err)
	}
	applyOK(t, s, testNow, signAll(t, f.b, f.network, 20, grants)...)
	wantOwners(t, s, f.b)
	restored, _, err := Restore(f.network, s.Records(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.EqualFunc(restored.Records(), s.Records(), bytes.Equal) || !slices.Equal(ownerKeys(restored), ownerKeys(s)) {
		t.Fatal("restored roster differs")
	}
	for _, key := range [][32]byte{f.phone.noise, f.c.noise, f.a.noise} {
		if _, _, ok := restored.Admit(key, testNow); ok {
			t.Fatalf("%x admitted", key)
		}
	}
}

func signAll(t testing.TB, signer identity, network [32]byte, seq uint64, grants []*wirepb.RecordPayload) [][]byte {
	envs := make([][]byte, 0, len(grants))
	for i, p := range grants {
		p.Seq = testSeq(seq + uint64(i))
		envs = append(envs, signed(t, signer, network, p))
	}
	return envs
}

// RetireGrants carries over what only the genesis granted, pins the owners
// it added, and refuses a second retirement.
func TestRetireGrants(t *testing.T) {
	f := newRetireFixture(t)
	s := New(f.network)
	bc := f.env(t, f.b, addKind, 5, f.c)
	applyOK(t, s, testNow, f.genesis, f.ab, bc, f.env(t, f.a, memberKind, 6, f.phone), f.env(t, f.a, networkKind, 7, f.a))
	if _, err := s.RetireGrants(f.a.pub, testNow); err == nil {
		t.Fatal("the genesis retired itself")
	}
	grants, err := s.RetireGrants(f.c.pub, testNow)
	if err != nil {
		t.Fatal(err)
	}
	kinds := make([]wirepb.RecordKind, 0, len(grants))
	for _, p := range grants {
		kinds = append(kinds, p.Kind)
	}
	if !slices.Equal(kinds, []wirepb.RecordKind{memberKind, revokeKind, retireKind, networkKind}) {
		t.Fatalf("grants %v", kinds)
	}
	if want := pinsOf(f.ab); !slices.EqualFunc(grants[2].PinnedOwnerAdds, want, bytes.Equal) {
		t.Fatal("pins")
	}
	applyOK(t, s, testNow, signAll(t, f.c, f.network, 20, grants)...)
	wantOwners(t, s, f.b, f.c)
	if _, _, ok := s.Admit(f.phone.noise, testNow); !ok {
		t.Fatal("the genesis's member lost")
	}
	if name, _ := s.NetworkName(); name != f.a.name {
		t.Fatalf("name %q", name)
	}
	if !s.Revoked(f.a.noise) {
		t.Fatal("the genesis Noise key not revoked")
	}
	if _, err := s.RetireGrants(f.b.pub, testNow); err == nil {
		t.Fatal("retired twice")
	}
	// Owners are then removed from the pinned roots, never down to none.
	if _, err := s.RemovalGrants(f.c.pub, f.b.pub, testNow); err == nil {
		t.Fatal("removed the owner c's chain goes through")
	}
	if _, err := s.RemovalGrants(f.b.pub, f.c.pub, testNow); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RemovalGrants(f.b.pub, f.a.pub, testNow); err == nil {
		t.Fatal("removed the genesis")
	}
}

// A stolen genesis key that fills the revokes cannot hold off its
// retirement: the revoke of its Noise key is left out, which retirement
// blocks anyway.
func TestRetireRevokesFull(t *testing.T) {
	f := newRetireFixture(t)
	s := New(f.network)
	applyOK(t, s, testNow, f.genesis, f.ab)
	batch := make([][]byte, 0, MaxRevokes)
	for i := range MaxRevokes {
		p := &wirepb.RecordPayload{Kind: revokeKind, Seq: testSeq(uint64(10 + i))}
		key := sha256.Sum256([]byte{byte(i), byte(i >> 8)})
		p.SubjectNoiseKey = key[:]
		batch = append(batch, signed(t, f.a, f.network, p))
	}
	applyOK(t, s, testNow, batch...)
	grants, err := s.RetireGrants(f.b.pub, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) != 1 || grants[0].Kind != retireKind {
		t.Fatalf("%d grants", len(grants))
	}
	applyOK(t, s, testNow, signAll(t, f.b, f.network, 1000, grants)...)
	wantOwners(t, s, f.b)
	if _, _, ok := s.Admit(f.a.noise, testNow); ok {
		t.Fatal("the retired genesis admitted")
	}
	// A higher self-signed owner-add moves the genesis record but makes
	// no owner: the Noise key it names is barred in turn, and the one it
	// replaces comes back only as an owner grants it.
	moved := payload(addKind, 2000, f.a)
	moved.SubjectNoiseKey = f.phone.noise[:]
	applyOK(t, s, testNow, signed(t, f.a, f.network, moved), f.env(t, f.a, memberKind, 2001, f.phone))
	wantOwners(t, s, f.b)
	for _, key := range [][32]byte{f.a.noise, f.phone.noise} {
		if _, _, ok := s.Admit(key, testNow); ok {
			t.Fatalf("%x admitted", key)
		}
	}
}

// convergence records: everything a retirement can meet at once.
func convergenceRecords(t testing.TB) (retireFixture, [][]byte) {
	f := newRetireFixture(t)
	higherAB := payload(addKind, 30, f.b)
	higherAB.SubjectNoiseKey = f.phone.noise[:]
	return f, [][]byte{
		f.genesis, f.ab, f.ac, f.ad, f.env(t, f.b, memberKind, 15, f.phone),
		retire(t, f.b, f.a, f.network, 10, f.ab, f.ac),
		retire(t, f.d, f.a, f.network, 11, f.ab, f.ac, f.ad),
		retire(t, f.c, f.a, f.network, 12, f.ac),
		f.env(t, f.a, removeKind, 13, f.c),
		signed(t, f.a, f.network, higherAB),
		retire(t, f.b, f.a, f.network, 14, f.ab),
		f.env(t, f.a, memberKind, 16, f.d),
	}
}

type view struct {
	records  [][]byte
	owners   [][32]byte
	admitted [][32]byte
	retired  bool
	orphaned bool
}

func viewOf(s *State, keys [][32]byte) view {
	v := view{records: s.Records(), owners: ownerKeys(s), retired: s.Retired(), orphaned: s.Orphaned()}
	for _, k := range keys {
		if _, _, ok := s.Admit(k, testNow); ok {
			v.admitted = append(v.admitted, k)
		}
	}
	return v
}

func sameView(a, b view) bool {
	return slices.EqualFunc(a.records, b.records, bytes.Equal) && slices.Equal(a.owners, b.owners) && slices.Equal(a.admitted, b.admitted) && a.retired == b.retired && a.orphaned == b.orphaned
}

// applyAll merges batches in order, holding a record refused for its
// signer until a later batch, as sync sends it again; each state reached
// restores to itself.
func applyAll(t testing.TB, network [32]byte, batches [][][]byte, keys [][32]byte, restore bool) *State {
	s := New(network)
	var held [][]byte
	for _, batch := range batches {
		batch = append(held, batch...)
		held = nil
		r, err := s.Apply(batch, testNow)
		if err != nil {
			t.Fatal(err)
		}
		for i, in := range r.Results {
			if !in.Accepted {
				if in.Code != CodeNotOwner {
					t.Fatalf("refused %s", in.Code)
				}
				held = append(held, batch[i])
			}
		}
		if !restore {
			continue
		}
		restored, _, err := Restore(network, s.Records(), testNow)
		if err != nil {
			t.Fatal(err)
		}
		if !sameView(viewOf(restored, keys), viewOf(s, keys)) {
			t.Fatal("restore differs")
		}
	}
	if len(held) != 0 {
		if _, err := s.Apply(held, testNow); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// Every order of the records, one at a time, and random batches of them
// leave the same roster as one merge of all.
func TestRetireConvergence(t *testing.T) {
	f, records := convergenceRecords(t)
	keys := [][32]byte{f.a.noise, f.b.noise, f.c.noise, f.d.noise, f.phone.noise}
	want := viewOf(applyAll(t, f.network, [][][]byte{records}, keys, true), keys)
	if !want.retired || !want.orphaned {
		t.Fatal("fixture not orphaned")
	}
	// Every order of the seven records that decide ownership, the others
	// first.
	head, tail := records[:5], records[5:]
	n := 0
	permute(tail, func(order [][]byte) {
		batches := [][][]byte{}
		for _, r := range append(slices.Clone(head), order...) {
			batches = append(batches, [][]byte{r})
		}
		if got := viewOf(applyAll(t, f.network, batches, keys, false), keys); !sameView(got, want) {
			t.Fatalf("order %d differs", n)
		}
		n++
	})
	rng := rand.New(rand.NewPCG(1, 2))
	for range 500 {
		order := slices.Clone(records)
		rng.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
		var batches [][][]byte
		for len(order) > 0 {
			k := 1 + rng.IntN(len(order))
			batches = append(batches, order[:k])
			order = order[k:]
		}
		if got := viewOf(applyAll(t, f.network, batches, keys, true), keys); !sameView(got, want) {
			t.Fatal("batches differ")
		}
	}
	// Without c's retirement, b's second and the higher owner-add of b,
	// b stays, and c is removed.
	partial := slices.DeleteFunc(slices.Clone(records), func(r []byte) bool {
		return bytes.Equal(r, records[7]) || bytes.Equal(r, records[9]) || bytes.Equal(r, records[10])
	})
	s := applyAll(t, f.network, [][][]byte{partial}, keys, true)
	wantOwners(t, s, f.b)
	survived := viewOf(s, keys)
	for range 50 {
		order := slices.Clone(partial)
		rng.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
		var batches [][][]byte
		for len(order) > 0 {
			k := 1 + rng.IntN(len(order))
			batches = append(batches, order[:k])
			order = order[k:]
		}
		if got := viewOf(applyAll(t, f.network, batches, keys, true), keys); !sameView(got, survived) {
			t.Fatal("batches of the surviving records differ")
		}
	}
	if _, _, ok := s.Admit(f.phone.noise, testNow); !ok {
		t.Fatal("b's member not admitted")
	}
}

func permute(items [][]byte, visit func([][]byte)) {
	var rec func(int)
	rec = func(k int) {
		if k == len(items) {
			visit(items)
			return
		}
		for i := k; i < len(items); i++ {
			items[k], items[i] = items[i], items[k]
			rec(k + 1)
			items[k], items[i] = items[i], items[k]
		}
	}
	rec(0)
}

// A guest roster takes genesis-retires; the revocation set carries them
// after owner-removes and before revokes, or leaves them out.
func TestRetireRevocations(t *testing.T) {
	f := newRetireFixture(t)
	s := New(f.network)
	applyOK(t, s, testNow, f.genesis, f.ab, f.ac, f.env(t, f.a, removeKind, 5, f.c), f.env(t, f.b, revokeKind, 6, f.phone), retire(t, f.b, f.a, f.network, 10, f.ab))
	kinds := func(envs [][]byte) []wirepb.RecordKind {
		var out []wirepb.RecordKind
		for _, env := range envs {
			r, err := parse(env, f.network)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, r.p.Kind)
		}
		return out
	}
	if got := kinds(s.Revocations(true)); !slices.Equal(got, []wirepb.RecordKind{addKind, addKind, addKind, removeKind, retireKind, revokeKind}) {
		t.Fatalf("set %v", got)
	}
	if got := kinds(s.Revocations(false)); slices.Contains(got, retireKind) {
		t.Fatalf("set %v", got)
	}
	guest := New(f.network)
	if _, err := guest.ApplyRevocations(s.Revocations(true), testNow); err != nil {
		t.Fatal(err)
	}
	if !guest.Retired() {
		t.Fatal("guest roster not retired")
	}
	if _, _, err := RestoreRevocations(f.network, guest.Records(), testNow); err != nil {
		t.Fatal(err)
	}
}

// SignGrants signs what a removal exists for or fails, and leaves out a
// carried-over grant it cannot sign rather than fail the batch.
func TestSignGrants(t *testing.T) {
	f := newRetireFixture(t)
	lifetime := uint64(MaxMemberLifetime.Milliseconds())
	member := payload(memberKind, 0, f.phone)
	member.Seq, member.ExpiresMs = 0, testSeq(365*24*3600*1000)
	name := &wirepb.RecordPayload{Kind: networkKind, Seq: MaxInteger, Name: "Home"}
	revoke := &wirepb.RecordPayload{Kind: revokeKind, SubjectNoiseKey: f.a.noise[:]}
	retirement := payload(retireKind, 0, f.a)
	retirement.Seq = 0
	envs, last, err := SignGrants(f.b.priv, f.network, []*wirepb.RecordPayload{member, revoke, retirement, name}, 0, testNow)
	if err != nil || len(envs) != 3 || last != testSeq(2) {
		t.Fatalf("%d records to %d: %v", len(envs), last, err)
	}
	for i, want := range []wirepb.RecordKind{revokeKind, retireKind, memberKind} {
		r, err := parse(envs[i], f.network)
		if err != nil || r.p.Kind != want || r.p.Seq != testSeq(uint64(i)) || want == memberKind && r.p.ExpiresMs != r.p.Seq+lifetime {
			t.Fatalf("record %d is %v: %v", i, r.p, err)
		}
	}
	if member.Seq != 0 || name.Seq != MaxInteger {
		t.Fatal("grants changed")
	}
	// A name above another owner's is signed above it.
	name.Seq = testSeq(50)
	if envs, last, err := SignGrants(f.b.priv, f.network, []*wirepb.RecordPayload{name}, 0, testNow); err != nil || len(envs) != 1 || last != testSeq(51) {
		t.Fatalf("name to %d: %v", last, err)
	}
	// Another's seq is followed up to MaxSeqLead ahead, and no further, but
	// where the signer's own is past it.
	lead := testSeq(uint64(MaxSeqLead.Milliseconds()))
	for _, tc := range []struct{ last, other, want uint64 }{{0, lead - 1, lead}, {0, lead, 0}, {lead + 5, lead + 3, lead + 6}, {lead + 5, lead + 6, 0}, {MaxInteger, 0, 0}} {
		if seq, ok := SeqAbove(tc.last, tc.other, testSeq(0)); ok != (tc.want != 0) || ok && seq != tc.want {
			t.Errorf("above %d and %d: %d, %v", tc.last, tc.other, seq, ok)
		}
	}
	// Where the signer's seqs run out, the owners are added again first:
	// what they signed was not copied, and counts only with them.
	remove, again := payload(removeKind, 0, f.c), payload(addKind, 0, f.c)
	remove.Seq, again.Seq = 0, 0
	envs, _, err = SignGrants(f.b.priv, f.network, []*wirepb.RecordPayload{member, again, remove}, MaxInteger-2, testNow)
	if err != nil || len(envs) != 2 {
		t.Fatalf("%d records at the greatest seqs: %v", len(envs), err)
	}
	for i, want := range []wirepb.RecordKind{removeKind, addKind} {
		if r, err := parse(envs[i], f.network); err != nil || r.p.Kind != want {
			t.Fatalf("record %d at the greatest seqs: %v", i, err)
		}
	}
	// What the batch exists for fails it.
	if _, _, err := SignGrants(f.b.priv, f.network, []*wirepb.RecordPayload{retirement}, MaxInteger, testNow); codeOf(err) != CodeRange {
		t.Fatalf("a genesis-retire past the greatest seq: %v", err)
	}
}
