package roster

import (
	"bytes"
	"crypto/sha256"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Bowl42/keywire/go/internal/wirepb"
)

func TestApplyAuthorization(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	b, phone := device("node-b"), device("phone-1")
	member := signed(t, b, network, payload(memberKind, 4, phone))
	r, err := s.Apply([][]byte{member}, testNow)
	if err != nil || r.Results[0].Code != CodeNotOwner || r.Changed {
		t.Fatalf("unauthorized: %+v %v", r, err)
	}
	applyOK(t, s, testNow, member, signed(t, a, network, payload(addKind, 2, b)))
	if role, _, ok := s.Admit(phone.noise, testNow); !ok || role != RoleMember {
		t.Fatal("batch owner-add did not authorize earlier grant")
	}
	applyOK(t, s, testNow, signed(t, a, network, payload(removeKind, 5, b)))
	if _, _, ok := s.Admit(phone.noise, testNow); ok {
		t.Fatal("removed owner's grant counts")
	}
	applyOK(t, s, testNow, member)
	if _, _, ok := s.Admit(phone.noise, testNow); ok {
		t.Fatal("replayed grant by removed owner counts")
	}
	before := s.Records()
	r, err = s.Apply([][]byte{signed(t, b, network, payload(removeKind, 6, a))}, testNow)
	if err != nil || r.Results[0].Code != CodeGenesis || !reflect.DeepEqual(before, s.Records()) {
		t.Fatal("v1 genesis removal changed state")
	}
}

func TestGenesisRetireCompromisedAndRejoin(t *testing.T) {
	s, keys, network, _ := chain(t, 1)
	a, b := keys[0], keys[1]
	evil, a2, d := device("evil"), device("node-a-rejoined"), device("node-d")
	// Re-joining machine keeps the same NodeID under a brand new keypair.
	a2.node = a.node

	retire := s.RemovalRecord(a.pub)
	retire.Seq = testSeq(10)
	applyOK(t, s, testNow, signed(t, b, network, retire))

	// Compromised genesis key attempts to add an attacker (even with a backdated
	// seq) and have that attacker remove b. Both must fail.
	evilAdd := signed(t, a, network, payload(addKind, 1, evil))
	evilRemoveB := signed(t, evil, network, payload(removeKind, 11, b))
	res, err := s.Apply([][]byte{evilAdd, evilRemoveB}, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if res.Results[1].Code != CodeNotOwner {
		t.Fatalf("attacker signed by retired genesis: %+v", res.Results[1])
	}
	if _, _, ok := s.Admit(evil.noise, testNow); ok {
		t.Fatal("owner added by retired genesis was admitted")
	}
	if _, _, ok := s.Admit(b.noise, testNow); !ok {
		t.Fatal("active owner b lost standing")
	}

	// Retired machine re-joins with a new keypair via b, and can invite d.
	applyOK(t, s, testNow,
		signed(t, b, network, payload(addKind, 12, a2)),
		signed(t, a2, network, payload(addKind, 13, d)),
	)
	for _, id := range []identity{b, a2, d} {
		if _, _, ok := s.Admit(id.noise, testNow); !ok {
			t.Fatalf("%s not admitted after rejoin", id.name)
		}
	}
}

func TestConcurrentMutualRemovalAfterGenesisRetire(t *testing.T) {
	a, b, c := device("genesis"), device("node-b"), device("node-c")
	network := NetworkID(a.pub)
	genesis := signed(t, a, network, payload(addKind, 1, a))
	ab := signed(t, a, network, payload(addKind, 2, b))
	ac := signed(t, a, network, payload(addKind, 3, c))

	base := New(network)
	applyOK(t, base, testNow, genesis, ab, ac)
	retire := base.RemovalRecord(a.pub)
	retire.Seq = testSeq(10)
	retireEnv := signed(t, b, network, retire)

	remC := signed(t, b, network, payload(removeKind, 20, c))
	remB := signed(t, c, network, payload(removeKind, 21, b))

	// Both merge orders must leave the exact same non-empty active owner set
	// (deterministic by (depth, record id), independent of seq), with genesis
	// remaining retired.
	remCID, remBID := sha256.Sum256(remC), sha256.Sum256(remB)
	wantSurvivor, wantRemoved := b, c
	if bytes.Compare(remBID[:], remCID[:]) < 0 {
		wantSurvivor, wantRemoved = c, b
	}
	for _, order := range [][][]byte{{remC, remB}, {remB, remC}} {
		s := New(network)
		applyOK(t, s, testNow, genesis, ab, ac, retireEnv)
		applyOK(t, s, testNow, order...)
		owners := s.Owners()
		if len(owners) != 1 || owners[0].SigningKey != wantSurvivor.pub {
			t.Fatalf("want only %s active, got %+v", wantSurvivor.name, owners)
		}
		if _, _, ok := s.Admit(wantSurvivor.noise, testNow); !ok {
			t.Fatalf("surviving owner %s not admitted", wantSurvivor.name)
		}
		if _, _, ok := s.Admit(wantRemoved.noise, testNow); ok {
			t.Fatalf("removed owner %s still admitted", wantRemoved.name)
		}
		if _, _, ok := s.Admit(a.noise, testNow); ok {
			t.Fatal("retired genesis came back to life")
		}
	}
}

func TestGenesisRetireAdversarial(t *testing.T) {
	t.Run("retired genesis cannot remove remaining owners", func(t *testing.T) {
		s, keys, network, _ := chain(t, 1)
		a, b := keys[0], keys[1]
		retire := s.RemovalRecord(a.pub)
		retire.Seq = testSeq(10)
		applyOK(t, s, testNow, signed(t, b, network, retire))

		// Compromised genesis key attempts to remove b directly.
		applyOK(t, s, testNow, signed(t, a, network, payload(removeKind, 11, b)))
		if _, _, ok := s.Admit(b.noise, testNow); !ok {
			t.Fatal("retired genesis removed active owner b")
		}
		if _, _, ok := s.Admit(a.noise, testNow); ok {
			t.Fatal("retired genesis admitted")
		}
	})

	t.Run("removed non-genesis owner cannot retire genesis", func(t *testing.T) {
		// Chain G -> A -> B; A removes B; removed B tries to issue GENESIS_RETIRE.
		s, keys, network, _ := chain(t, 2)
		g, a, b := keys[0], keys[1], keys[2]
		retireByB := s.RemovalRecord(g.pub)
		retireByB.Seq = testSeq(20)
		retireEnv := signed(t, b, network, retireByB)

		applyOK(t, s, testNow, signed(t, a, network, payload(removeKind, 15, b)))
		applyOK(t, s, testNow, retireEnv)
		if _, _, ok := s.Admit(g.noise, testNow); !ok {
			t.Fatal("removed owner b retired genesis")
		}
		if _, _, ok := s.Admit(a.noise, testNow); !ok {
			t.Fatal("active owner a lost standing")
		}
		if _, _, ok := s.Admit(b.noise, testNow); ok {
			t.Fatal("removed owner b regained standing")
		}
	})

	t.Run("backdated seq removal by deeper owner cannot beat ancestor", func(t *testing.T) {
		// Chain G -> A -> B; B retires G; A removes B while B backdates seq=1 to remove A.
		s, keys, network, _ := chain(t, 2)
		g, a, b := keys[0], keys[1], keys[2]
		retire := s.RemovalRecord(g.pub)
		retire.Seq = testSeq(10)
		applyOK(t, s, testNow, signed(t, b, network, retire))

		remB := signed(t, a, network, payload(removeKind, 100, b))
		remA := signed(t, b, network, payload(removeKind, 1, a))
		applyOK(t, s, testNow, remA, remB)
		owners := s.Owners()
		if len(owners) != 1 || owners[0].SigningKey != a.pub {
			t.Fatalf("ancestor a (depth 1) must beat descendant b (depth 2) regardless of seq: got %+v", owners)
		}
	})

	t.Run("invalid lower-id retire does not evict valid retire", func(t *testing.T) {
		// G adds B and C. C signs an invalid GENESIS_RETIRE (pinning only a fake id
		// that does not reach C), while B signs a valid GENESIS_RETIRE. Both are
		// keyed by signer so C's invalid record cannot evict B's valid record.
		a, b, c := device("genesis"), device("node-b"), device("node-c")
		network := NetworkID(a.pub)
		genesis := signed(t, a, network, payload(addKind, 1, a))
		ab := signed(t, a, network, payload(addKind, 2, b))
		ac := signed(t, a, network, payload(addKind, 3, c))
		s := New(network)
		applyOK(t, s, testNow, genesis, ab, ac)

		validRetire := s.RemovalRecord(a.pub)
		validRetire.Seq = testSeq(10)
		validEnv := signed(t, b, network, validRetire)
		validID := sha256.Sum256(validEnv)

		// Brute-force a seq for C's invalid retire so its SHA-256 id is strictly lower than validID.
		fakePin := sha256.Sum256([]byte("nonexistent"))
		var invalidEnv []byte
		for seq := uint64(1); seq < 1000; seq++ {
			cand := signed(t, c, network, &wirepb.RecordPayload{
				Kind:              retireKind,
				Seq:               testSeq(seq),
				SubjectSigningKey: a.pub[:],
				AcceptedOwnerAdds: [][]byte{fakePin[:]},
			})
			id := sha256.Sum256(cand)
			if bytes.Compare(id[:], validID[:]) < 0 {
				invalidEnv = cand
				break
			}
		}
		if invalidEnv == nil {
			t.Fatal("failed to find lower-id invalid retire")
		}
		applyOK(t, s, testNow, invalidEnv, validEnv)
		if _, _, ok := s.Admit(a.noise, testNow); ok {
			t.Fatal("invalid lower-id retire evicted valid retire")
		}
		if _, _, ok := s.Admit(b.noise, testNow); !ok {
			t.Fatal("b lost standing")
		}
	})
}

func TestGenesisRetireMergeOrderAndBatchSplits(t *testing.T) {
	a, b, c, d := device("genesis"), device("node-b"), device("node-c"), device("node-d")
	phone := device("phone")
	network := NetworkID(a.pub)
	genesis := signed(t, a, network, payload(addKind, 1, a))
	ab := signed(t, a, network, payload(addKind, 2, b))
	ac := signed(t, a, network, payload(addKind, 3, c))
	ad := signed(t, a, network, payload(addKind, 4, d))
	revPhone := signed(t, c, network, payload(revokeKind, 5, phone))
	remCByA := signed(t, a, network, payload(removeKind, 6, c))

	base := New(network)
	applyOK(t, base, testNow, genesis, ab, ac, ad, revPhone, remCByA)
	grants, err := base.RemovalGrants(b.pub, a.pub, testNow)
	if err != nil {
		t.Fatal(err)
	}
	retire := base.RemovalRecord(a.pub)
	retire.Seq = testSeq(10)
	retireEnv := signed(t, b, network, retire)
	all := [][]byte{genesis, ab, ac, ad, revPhone, remCByA, retireEnv}
	for i, g := range grants {
		g.Seq = testSeq(uint64(11 + i))
		all = append(all, signed(t, b, network, g))
	}
	all = append(all, signed(t, b, network, payload(removeKind, 20, d)))

	ref := New(network)
	applyOK(t, ref, testNow, all...)
	refRecords := ref.Records()
	refDigests := ref.Digests()

	// Try multiple batch sizes and orderings (with genesis+adds present so signers resolve).
	orders := [][][]byte{
		all,
		append(append([][]byte{}, all[:4]...), slices.Clone(all[4:])...),
	}
	revTail := slices.Clone(all[4:])
	slices.Reverse(revTail)
	orders = append(orders, append(slices.Clone(all[:4]), revTail...))

	for _, order := range orders {
		for _, batchSize := range []int{1, 2, 3, len(order)} {
			s := New(network)
			for i := 0; i < len(order); i += batchSize {
				end := min(i+batchSize, len(order))
				if _, err := s.Apply(order[i:end], testNow); err != nil {
					t.Fatalf("batchSize=%d: %v", batchSize, err)
				}
			}
			if !reflect.DeepEqual(s.Records(), refRecords) {
				t.Fatalf("batchSize=%d diverged records", batchSize)
			}
			if !reflect.DeepEqual(s.Digests(), refDigests) {
				t.Fatalf("batchSize=%d diverged digests", batchSize)
			}
		}
	}
}

func TestGenesisRetireRestoreConsistency(t *testing.T) {
	// G adds A, B, and C; A revokes phone; G removes A; B retires G via RemovalGrants.
	// Restore() must succeed and preserve A's removal and A's sticky revocation.
	g, a, b, c, phone := device("genesis"), device("node-a"), device("node-b"), device("node-c"), device("phone")
	network := NetworkID(g.pub)
	s := New(network)
	applyOK(t, s, testNow,
		signed(t, g, network, payload(addKind, 1, g)),
		signed(t, g, network, payload(addKind, 2, a)),
		signed(t, g, network, payload(addKind, 3, b)),
		signed(t, g, network, payload(addKind, 4, c)),
		signed(t, a, network, payload(revokeKind, 5, phone)),
		signed(t, g, network, payload(removeKind, 6, a)),
	)
	grants, err := s.RemovalGrants(b.pub, g.pub, testNow)
	if err != nil {
		t.Fatal(err)
	}
	retire := s.RemovalRecord(g.pub)
	retire.Seq = testSeq(10)
	batch := [][]byte{signed(t, b, network, retire)}
	for i, p := range grants {
		p.Seq = testSeq(uint64(11 + i))
		batch = append(batch, signed(t, b, network, p))
	}
	applyOK(t, s, testNow, batch...)

	restored, _, err := Restore(network, s.Records(), testNow)
	if err != nil {
		t.Fatalf("Restore after genesis retire with previously removed owner: %v", err)
	}
	if !reflect.DeepEqual(restored.Records(), s.Records()) {
		t.Fatal("restored records differ")
	}
	if !restored.Revoked(phone.noise) {
		t.Fatal("sticky revocation by previously removed owner lost on Restore")
	}
	if _, _, ok := restored.Admit(a.noise, testNow); ok {
		t.Fatal("previously removed owner a re-admitted on Restore")
	}
	if _, _, ok := restored.Admit(g.noise, testNow); ok {
		t.Fatal("retired genesis re-admitted on Restore")
	}
	if _, _, ok := restored.Admit(b.noise, testNow); !ok {
		t.Fatal("active owner b lost on Restore")
	}

	// Now C removes B (who signed the active GENESIS_RETIRE).
	// RemovalGrants must re-sign GENESIS_RETIRE under C so genesis stays retired.
	grants, err = s.RemovalGrants(c.pub, b.pub, testNow)
	if err != nil {
		t.Fatal(err)
	}
	remB := s.RemovalRecord(b.pub)
	remB.Seq = testSeq(30)
	batch = [][]byte{signed(t, c, network, remB)}
	for i, p := range grants {
		p.Seq = testSeq(uint64(31 + i))
		batch = append(batch, signed(t, c, network, p))
	}
	applyOK(t, s, testNow, batch...)

	restored2, _, err := Restore(network, s.Records(), testNow)
	if err != nil {
		t.Fatalf("Restore after removing retiring owner: %v", err)
	}
	if _, _, ok := restored2.Admit(g.noise, testNow); ok {
		t.Fatal("genesis un-retired when retiring owner b was removed")
	}
	if _, _, ok := restored2.Admit(b.noise, testNow); ok {
		t.Fatal("removed owner b still admitted")
	}
	if _, _, ok := restored2.Admit(c.noise, testNow); !ok {
		t.Fatal("active owner c lost")
	}
}

func TestStickyRevoke(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	b, phone := device("node-b"), device("phone-1")
	revoke := signed(t, b, network, payload(revokeKind, 4, phone))
	applyOK(t, s, testNow, signed(t, a, network, payload(addKind, 2, b)), signed(t, a, network, payload(memberKind, 3, phone)), revoke)
	applyOK(t, s, testNow, signed(t, a, network, payload(removeKind, 5, b)))
	if _, _, ok := s.Admit(phone.noise, testNow); ok {
		t.Fatal("removal undid revocation")
	}
	found := false
	for _, env := range s.Records() {
		found = found || bytes.Equal(env, revoke)
	}
	if !found {
		t.Fatal("sticky revoke was discarded")
	}
	applyOK(t, s, testNow, signed(t, a, network, payload(memberKind, 6, phone)))
	if _, _, ok := s.Admit(phone.noise, testNow); ok {
		t.Fatal("renewal undid revocation")
	}
	applyOK(t, s, testNow.Add(time.Hour+MemberRetention+time.Millisecond))
	if len(s.Records()) != 4 {
		t.Fatalf("expired member dropped before revoke: %d", len(s.Records()))
	}
	applyOK(t, s, testNow.Add(RevokeRetention+time.Second))
	if len(s.Records()) != 3 {
		t.Fatalf("unreferenced old revoke not dropped: %d", len(s.Records()))
	}
}

func TestLatestExpiryAndEquivocation(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	phone := device("phone-1")
	p := payload(memberKind, 100, phone)
	old := signed(t, a, network, p)
	p.ExpiresMs++
	p.Seq = testSeq(1)
	p.Name = "phone-renewed"
	renewed := signed(t, a, network, p)
	applyOK(t, s, testNow, renewed, old)
	if _, name, ok := s.Admit(phone.noise, testNow); !ok || name != "phone-renewed" {
		t.Fatal("sequence beat expiry")
	}
	p.Name = "phone-other"
	equivocation := signed(t, a, network, p)
	applyOK(t, s, testNow, equivocation)
	aID, bID := sha256.Sum256(renewed), sha256.Sum256(equivocation)
	name := "phone-renewed"
	if bytes.Compare(bID[:], aID[:]) > 0 {
		name = "phone-other"
	}
	if _, got, _ := s.Admit(phone.noise, testNow); got != name {
		t.Fatal("record-id tie-break")
	}
}

func TestAdmissionBoundary(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	phone := device("phone-1")
	p := payload(memberKind, 2, phone)
	p.ExpiresMs = uint64(testNow.UnixMilli())
	applyOK(t, s, testNow, signed(t, a, network, p))
	for _, delta := range []time.Duration{-time.Millisecond, 0, time.Millisecond} {
		now := testNow.Add(MemberGrace + delta)
		_, _, ok := s.Admit(phone.noise, now)
		if ok != (delta < 0) || (len(s.Members(now)) == 1) != ok {
			t.Fatalf("grace delta %s", delta)
		}
	}
}

func TestCopies(t *testing.T) {
	s, a, network, genesis := newGenesis(t)
	before := s.Records()
	genesis[1] ^= 1
	records := s.Records()
	records[0][1] ^= 1
	if !reflect.DeepEqual(before, s.Records()) {
		t.Fatal("envelope mutation escaped")
	}
	node := signed(t, a, network, payload(nodeKind, 2, a))
	applyOK(t, s, testNow, node)
	owners := s.Owners()
	owners[0].Name = "changed"
	owners[0].Endpoints[0] = "ws://changed.example"
	if s.Owners()[0].Name != "node-a" || s.Owners()[0].Endpoints[0] == owners[0].Endpoints[0] {
		t.Fatal("owner mutation escaped")
	}
	credentials := s.Credentials(a.noise, testNow)
	credentials[0][1] ^= 1
	if bytes.Equal(credentials[0], s.Credentials(a.noise, testNow)[0]) {
		t.Fatal("credentials mutation escaped")
	}
}

func TestDuplicatesAndRetention(t *testing.T) {
	s, a, network, genesis := newGenesis(t)
	phone := device("phone-1")
	member := signed(t, a, network, payload(memberKind, 2, phone))
	r := applyOK(t, s, testNow, genesis, member, member)
	if r.Results[0].Changed || !r.Results[1].Changed || r.Results[2].Changed || !r.Changed {
		t.Fatalf("duplicates: %+v", r)
	}
	before := s.Records()
	r = applyOK(t, s, testNow, member)
	if r.Changed || r.Results[0].Changed || !reflect.DeepEqual(before, s.Records()) {
		t.Fatal("duplicate changed state")
	}
	r = applyOK(t, s, testNow.Add(MemberRetention+time.Hour+time.Millisecond), member)
	if r.Results[0].Changed || !r.Changed || len(s.Records()) != 1 {
		t.Fatal("held duplicate should be accepted before expired record is retained away")
	}
	r, err := s.Apply([][]byte{member}, testNow.Add(MemberRetention+time.Hour+time.Millisecond))
	if err != nil || r.Results[0].Code != CodeExpired {
		t.Fatal("expired new member was accepted")
	}
}

func TestMergePermutation(t *testing.T) {
	_, keys, network, adds := chain(t, 3)
	envs := slices.Clone(adds)
	phone := device("phone-1")
	for i := range keys {
		envs = append(envs, signed(t, keys[i], network, payload(memberKind, uint64(i+10), phone)), signed(t, keys[i], network, payload(nodeKind, 20, keys[i])))
	}
	envs = append(envs, signed(t, keys[0], network, payload(removeKind, 30, keys[2])))
	rng := rand.New(rand.NewPCG(1, 2))
	var want [][]byte
	var wantOwners []Owner
	for range 30 {
		rng.Shuffle(len(envs), func(i, j int) { envs[i], envs[j] = envs[j], envs[i] })
		s := New(network)
		applyOK(t, s, testNow, envs...)
		if want == nil {
			want = s.Records()
			wantOwners = s.Owners()
		} else if !reflect.DeepEqual(want, s.Records()) || !reflect.DeepEqual(wantOwners, s.Owners()) {
			t.Fatal("batch order changed projection")
		}
		r := applyOK(t, s, testNow)
		if r.Changed {
			t.Fatal("empty apply changed retention at the same time")
		}
	}
}

func TestOwnerNoiseCannotBecomeMember(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	b := device("node-b")
	applyOK(t, s, testNow, signed(t, a, network, payload(addKind, 2, b)), signed(t, a, network, payload(memberKind, 3, b)))
	if role, _, _ := s.Admit(b.noise, testNow); role != RoleOwner {
		t.Fatal("owner did not take precedence")
	}
	applyOK(t, s, testNow, signed(t, a, network, payload(removeKind, 4, b)))
	if _, _, ok := s.Admit(b.noise, testNow); ok {
		t.Fatal("removed owner became member")
	}
}

func TestOwnerDisplayAndNoise(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	b := device("node-b")
	applyOK(t, s, testNow, signed(t, a, network, payload(addKind, 2, b)))
	p := payload(nodeKind, 3, b)
	p.Name = "node-display"
	p.Endpoints = []string{"ws://node-b.example:8443/ws"}
	applyOK(t, s, testNow, signed(t, b, network, p))
	p = payload(addKind, 4, b)
	p.Name = "node-grant-name"
	newNoise := device("node-b-new").noise
	p.SubjectNoiseKey = newNoise[:]
	applyOK(t, s, testNow, signed(t, a, network, p))
	for _, o := range s.Owners() {
		if o.SigningKey == b.pub && (o.Name != "node-display" || len(o.Endpoints) != 1) {
			t.Fatal("grant overwrote display record")
		}
	}
	if _, _, ok := s.Admit(b.noise, testNow); ok {
		t.Fatal("old owner noise still admits")
	}
}

func TestRevokeBeforeMember(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	phone := device("phone-1")
	revoke := signed(t, a, network, payload(revokeKind, 3, phone))
	applyOK(t, s, testNow, revoke)
	if _, retained := findRecord(s.records, sha256.Sum256(revoke)); !retained {
		t.Fatal("revoke disappeared before member arrived")
	}
	applyOK(t, s, testNow, signed(t, a, network, payload(memberKind, 2, phone)))
	if _, _, ok := s.Admit(phone.noise, testNow); ok {
		t.Fatal("out-of-order member undid revocation")
	}
}

func TestOwnerNoiseRevoke(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	b := device("node-b")
	applyOK(t, s, testNow, signed(t, a, network, payload(addKind, 2, b)))
	p := payload(revokeKind, 3, b)
	revoke := signed(t, a, network, p)
	applyOK(t, s, testNow, revoke)
	later := time.UnixMilli(int64(p.Seq)).Add(RevokeRetention + time.Millisecond)
	applyOK(t, s, later)
	if _, _, ok := s.Admit(b.noise, later); ok {
		t.Fatal("revoked owner admitted")
	}
	if _, retained := findRecord(s.records, sha256.Sum256(revoke)); !retained {
		t.Fatal("owner's revoke disappeared without member records")
	}
	if !s.graph.active[b.pub] {
		t.Fatal("Noise revocation changed signing authority")
	}
}

func TestRemovedOwnerPreservesDescendantStanding(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	b, c, phone, phone2 := device("node-b"), device("node-c"), device("phone-1"), device("phone-2")
	descendant := signed(t, b, network, payload(addKind, 3, c))
	bMember := signed(t, b, network, payload(memberKind, 5, phone2))
	revoke := signed(t, c, network, payload(revokeKind, 6, phone))
	applyOK(t, s, testNow, signed(t, a, network, payload(addKind, 2, b)), descendant, signed(t, a, network, payload(memberKind, 4, phone)), bMember, revoke)
	applyOK(t, s, testNow, signed(t, a, network, payload(removeKind, 7, b)))
	for _, key := range [][32]byte{b.pub, c.pub} {
		if !s.graph.ever[key] || s.graph.active[key] {
			t.Fatal("owner removal erased E or kept descendant in O")
		}
	}
	for _, key := range [][32]byte{b.noise, c.noise, phone.noise, phone2.noise} {
		if _, _, ok := s.Admit(key, testNow); ok {
			t.Fatal("removed owner, descendant or revoked member admitted")
		}
	}
	for _, env := range [][]byte{descendant, revoke} {
		if _, retained := findRecord(s.records, sha256.Sum256(env)); !retained {
			t.Fatal("ancestry or sticky revoke dropped")
		}
	}
	if _, retained := findRecord(s.records, sha256.Sum256(bMember)); retained {
		t.Fatal("removed owner's member grant retained")
	}
	// Reloading from retained envelopes preserves authorization without extra history.
	reloaded := New(network)
	applyOK(t, reloaded, testNow, s.Records()...)
	applyOK(t, reloaded, testNow, signed(t, c, network, payload(revokeKind, 8, phone2)))
	applyOK(t, reloaded, testNow, signed(t, a, network, payload(addKind, 9, c)))
	if role, _, ok := reloaded.Admit(c.noise, testNow); !ok || role != RoleOwner {
		t.Fatal("direct owner-add did not restore descendant")
	}
	if _, _, ok := reloaded.Admit(phone.noise, testNow); ok {
		t.Fatal("restoring descendant undid revocation")
	}
}
