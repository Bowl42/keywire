package roster

import (
	"crypto/sha256"
	"testing"
	"time"
)

type ownerVector struct {
	Signing   string   `json:"signing"`
	Noise     string   `json:"noise"`
	NodeID    string   `json:"node_id"`
	Name      string   `json:"name"`
	Endpoints []string `json:"endpoints"`
	Conflict  bool     `json:"conflict"`
}

type memberVector struct {
	Noise   string `json:"noise"`
	Name    string `json:"name"`
	Expires uint64 `json:"expires"`
	Signer  string `json:"signer"`
	// SigningKey is the member's statement key, absent for none.
	SigningKey string `json:"signing_key,omitempty"`
	App        string `json:"app,omitempty"`
}

type serviceVector struct {
	Signing   string   `json:"signing"`
	Noise     string   `json:"noise"`
	NodeID    string   `json:"node_id"`
	App       string   `json:"app"`
	Name      string   `json:"name"`
	Endpoints []string `json:"endpoints,omitempty"`
	Expires   uint64   `json:"expires"`
	Signer    string   `json:"signer"`
	Conflict  bool     `json:"conflict"`
}

// serviceDigestVector is the digest of a service bucket that has records.
type serviceDigestVector struct {
	Bucket int    `json:"bucket"`
	Digest string `json:"digest"`
}

type admittedVector struct {
	Noise string `json:"noise"`
	Role  Role   `json:"role"`
	Name  string `json:"name"`
}

type digestVector struct {
	Signer string `json:"signer"`
	MaxSeq uint64 `json:"max_seq"`
	Digest string `json:"digest"`
}

type inputVector struct {
	Accepted bool `json:"accepted"`
	Code     Code `json:"code,omitempty"`
	Changed  bool `json:"changed"`
}

type mergeExpect struct {
	NetworkName string           `json:"network_name,omitempty"`
	Retired     bool             `json:"retired,omitempty"`
	Orphaned    bool             `json:"orphaned,omitempty"`
	Error       *Code            `json:"error"`
	Results     []inputVector    `json:"results"`
	Changed     bool             `json:"changed"`
	Owners      []ownerVector    `json:"owners"`
	Members     []memberVector   `json:"members"`
	Admitted    []admittedVector `json:"admitted"`
	NotAdmitted []string         `json:"not_admitted"`
	Retained    []string         `json:"retained"`
	Digests     []digestVector   `json:"digests"`

	Services       []serviceVector       `json:"services,omitempty"`
	ServiceDigests []serviceDigestVector `json:"service_digests,omitempty"`
}

type mergeStep struct {
	Now    int64       `json:"now"`
	Apply  []string    `json:"apply"`
	Expect mergeExpect `json:"expect"`
}

type mergeScenario struct {
	Name  string      `json:"name"`
	Steps []mergeStep `json:"steps"`
}

type mergeFile struct {
	NetworkID string          `json:"network_id"`
	Keys      []vectorKey     `json:"keys"`
	Scenarios []mergeScenario `json:"scenarios"`
}

func snapshot(s *State, r Result, err error, now time.Time, queries [][32]byte) mergeExpect {
	e := mergeExpect{Results: []inputVector{}, Owners: []ownerVector{}, Members: []memberVector{}, Admitted: []admittedVector{}, NotAdmitted: []string{}, Retained: []string{}, Digests: []digestVector{}, Changed: r.Changed}
	e.NetworkName, _ = s.NetworkName()
	e.Retired, e.Orphaned = s.Retired(), s.Orphaned()
	if err != nil {
		c := codeOf(err)
		e.Error = &c
	}
	for _, in := range r.Results {
		e.Results = append(e.Results, inputVector(in))
	}
	for _, o := range s.Owners() {
		endpoints := o.Endpoints
		if endpoints == nil {
			endpoints = []string{}
		}
		e.Owners = append(e.Owners, ownerVector{hx(o.SigningKey[:]), hx(o.NoiseKey[:]), hx(o.NodeID[:]), o.Name, endpoints, o.Conflict})
	}
	for _, m := range s.Members(now) {
		v := memberVector{Noise: hx(m.NoiseKey[:]), Name: m.Name, Expires: m.ExpiresMs, Signer: hx(m.Signer[:]), App: m.App}
		if m.SigningKey != ([32]byte{}) {
			v.SigningKey = hx(m.SigningKey[:])
		}
		e.Members = append(e.Members, v)
	}
	for _, q := range queries {
		role, name, ok := s.Admit(q, now)
		if ok {
			e.Admitted = append(e.Admitted, admittedVector{hx(q[:]), role, name})
		} else {
			e.NotAdmitted = append(e.NotAdmitted, hx(q[:]))
		}
	}
	for _, env := range s.Records() {
		id := sha256.Sum256(env)
		e.Retained = append(e.Retained, hx(id[:]))
	}
	for _, d := range s.Digests() {
		e.Digests = append(e.Digests, digestVector{hx(d.Signer[:]), d.MaxSeq, hx(d.Digest[:])})
	}
	for _, v := range s.Services(now) {
		e.Services = append(e.Services, serviceVector{hx(v.SigningKey[:]), hx(v.NoiseKey[:]), hx(v.NodeID[:]), v.App, v.Name, v.Endpoints, v.ExpiresMs, hx(v.Signer[:]), v.Conflict})
	}
	for i, d := range s.ServiceDigests() {
		if d != ([32]byte{}) {
			e.ServiceDigests = append(e.ServiceDigests, serviceDigestVector{i, hx(d[:])})
		}
	}
	return e
}

func mergeVectors(t *testing.T) mergeFile {
	a, b, c, d := device("node-a"), device("node-b"), device("node-c"), device("node-d")
	phone, phone2, unknown := device("phone-1"), device("phone-2"), device("phone-unknown")
	network := NetworkID(a.pub)
	keys := []identity{a, b, c, d, phone, phone2, unknown}
	queries := make([][32]byte, 0, len(keys))
	for _, k := range keys {
		queries = append(queries, k.noise)
	}
	f := mergeFile{NetworkID: hx(network[:]), Keys: namedKeys(keys...)}
	env := func(signer identity, kind int, seq uint64, subject identity) []byte {
		p := payloadKind(kind)
		p = payload(p.Kind, seq, subject)
		return signed(t, signer, network, p)
	}
	genesis := env(a, 3, 1, a)
	ab, ac, bc, cd := env(a, 3, 2, b), env(a, 3, 3, c), env(b, 3, 4, c), env(c, 3, 5, d)
	memberA, memberB := env(a, 1, 10, phone), env(b, 1, 11, phone)
	revokeB, removeB := env(b, 2, 12, phone), env(a, 4, 13, b)
	var s *State
	var scenario *mergeScenario
	start := func(name string) {
		f.Scenarios = append(f.Scenarios, mergeScenario{Name: name})
		scenario = &f.Scenarios[len(f.Scenarios)-1]
		s = New(network)
	}
	step := func(now time.Time, envs ...[]byte) {
		r, err := s.Apply(envs, now)
		st := mergeStep{Now: now.UnixMilli(), Apply: []string{}, Expect: snapshot(s, r, err, now, queries)}
		for _, b := range envs {
			st.Apply = append(st.Apply, hx(b))
		}
		scenario.Steps = append(scenario.Steps, st)
	}
	start("sticky-revoke")
	step(testNow, genesis, ab, memberB, revokeB)
	step(testNow, removeB, memberA)
	start("latest-expiry-wins")
	step(testNow, genesis, memberA)
	p := payload(memberKind, 1, phone)
	p.Name = "phone-renewed"
	p.ExpiresMs += 3600000
	step(testNow, signed(t, a, network, p))
	start("three-deep-owner-chain")
	step(testNow, genesis, ab, bc, cd, env(d, 1, 6, phone))
	start("record-before-signer-owner-add")
	step(testNow, genesis, memberB, ab)
	start("non-owner-signer-rejected")
	step(testNow, genesis, memberB)
	start("owner-remove-drops-grants-keeps-revokes")
	step(testNow, genesis, ab, bc, memberB, env(a, 1, 20, phone2), env(b, 2, 21, phone2), env(b, 5, 22, b))
	step(testNow, removeB)
	step(testNow, env(b, 1, 23, phone), env(b, 2, 24, phone2))
	start("mutual-removal")
	step(testNow, genesis, ab, ac)
	step(testNow, env(b, 4, 10, c), env(c, 4, 11, b))
	start("genesis-removal-rejected")
	step(testNow, genesis, ab)
	step(testNow, env(b, 4, 10, a))
	start("superseded-node-record")
	step(testNow, genesis, env(a, 5, 2, a))
	p = payload(nodeKind, 3, a)
	p.Name = "node-renamed"
	p.Endpoints = []string{"ws://node-a.example:8443/ws"}
	step(testNow, signed(t, a, network, p))
	step(testNow, env(a, 5, 2, a))
	start("equivocation-tie-by-record-id")
	p = payload(memberKind, 2, phone)
	p.Name = "phone-first"
	first := signed(t, a, network, p)
	p.Name = "phone-second"
	second := signed(t, a, network, p)
	step(testNow, genesis, first)
	step(testNow, second)
	step(testNow, first, second)
	start("expired-rejected-and-retained-member-dropped")
	step(testNow, genesis, memberA)
	later := testNow.Add(time.Hour + MemberRetention + time.Millisecond)
	step(later)
	step(later, memberA)
	start("admission-five-minute-boundary")
	p = payload(memberKind, 2, phone)
	p.ExpiresMs = uint64(testNow.UnixMilli())
	step(testNow, genesis, signed(t, a, network, p))
	step(testNow.Add(MemberGrace - time.Millisecond))
	step(testNow.Add(MemberGrace))
	step(testNow.Add(MemberGrace + time.Millisecond))
	start("over-limit-batch")
	step(testNow, genesis)
	batch := make([][]byte, 513)
	for i := range batch {
		batch[i] = memberA
	}
	step(testNow, batch...)
	start("duplicate-no-op")
	step(testNow, genesis, memberA, memberA)
	step(testNow, genesis, memberA)
	start("revoke-before-member")
	step(testNow, genesis, env(a, 2, 30, phone))
	step(testNow, memberA)
	start("unreferenced-revoke-sixty-day-boundary")
	revoke := env(a, 2, 30, phone)
	step(testNow, genesis, revoke)
	boundary := time.UnixMilli(int64(testSeq(30))).Add(RevokeRetention)
	step(boundary.Add(-time.Millisecond))
	step(boundary)
	step(boundary.Add(time.Millisecond), revoke)
	start("owner-noise-revoke-retained")
	step(testNow, genesis, ab)
	step(testNow, env(a, 2, 30, b))
	step(boundary.Add(time.Millisecond))
	// Of a key's revokes the latest is kept: b's older one, of a lower record
	// id, changes nothing, though alone it would be dropped at once.
	older := olderRevoke(t, b, network, phone, revoke, true)
	start("older-revoke-replaces-no-newer")
	step(testNow, genesis, ab, revoke)
	step(testNow, older)
	step(testNow, memberA)
	step(testNow.Add(time.Hour+MemberRetention+time.Millisecond), older)
	step(boundary)
	start("older-revoke-by-removed-owner")
	step(testNow, genesis, ab, revoke, removeB)
	step(testNow, older)
	step(testNow, memberA)
	start("older-revoke-in-one-batch")
	step(testNow, genesis, ab, older, revoke)
	step(testNow, memberA)
	start("newer-revoke-replaces-older")
	step(testNow, genesis, ab, memberA, older)
	step(testNow, revoke)
	step(testNow, older)
	start("revoke-tie-by-record-id")
	tieA, tieB := env(a, 2, 30, phone), env(b, 2, 30, phone)
	step(testNow, genesis, ab, tieA)
	step(testNow, tieB)
	step(testNow, tieA, tieB)
	start("revoke-tie-lower-id-first")
	step(testNow, genesis, ab, tieB)
	step(testNow, tieA)
	step(testNow, tieB)
	start("revoke-at-greatest-seq")
	greatest := payload(revokeKind, 0, phone)
	greatest.Seq = MaxInteger
	step(testNow, genesis, ab, revoke)
	step(testNow, signed(t, b, network, greatest))
	step(testNow, memberA)
	step(boundary)
	start("removed-owner-preserves-descendant-standing")
	step(testNow, genesis, ab, bc, memberA, env(b, 1, 25, phone2), env(c, 2, 26, phone))
	step(testNow, removeB)
	step(testNow, env(a, 3, 28, c))
	start("node-id-conflict-until-one-is-removed")
	// c is made an owner under b's node id, as when b's keys are replaced.
	p = payload(addKind, 6, c)
	p.NodeId = b.node[:]
	step(testNow, genesis, ab)
	step(testNow, signed(t, a, network, p))
	step(testNow, removeB)
	start("node-id-of-genesis-taken")
	p = payload(addKind, 6, c)
	p.NodeId = a.node[:]
	step(testNow, genesis, signed(t, a, network, p))
	step(testNow, env(a, 4, 7, c))
	start("network-name-competing-owners")
	step(testNow, genesis, ab, env(a, 6, 10, a))
	step(testNow, env(b, 6, 11, b))
	step(testNow, env(a, 6, 11, a))
	step(testNow, env(a, 6, 12, a))
	step(testNow, env(b, 6, 13, b))
	step(testNow, removeB)
	step(testNow, env(b, 6, 14, b))
	start("member-signing-key-from-highest-record")
	keyed := payload(memberKind, 40, phone)
	keyed.SubjectSigningKey = phone.pub[:]
	step(testNow, genesis, ab, signed(t, a, network, keyed))
	// A higher record without the key drops it; a lower one with it counts
	// for nothing; a renewal carrying it restores it.
	dropped := payload(memberKind, 41, phone)
	dropped.ExpiresMs += 3600000
	step(testNow, signed(t, b, network, dropped))
	keyed.Seq = testSeq(42)
	step(testNow, signed(t, a, network, keyed))
	renewed := payload(memberKind, 43, phone)
	renewed.ExpiresMs += 7200000
	renewed.SubjectSigningKey = phone.pub[:]
	step(testNow, signed(t, a, network, renewed))
	ad := env(a, 3, 6, d)
	start("genesis-retire")
	step(testNow, genesis, ab, ac, memberA, env(a, 6, 7, a), env(b, 1, 8, phone2))
	// The genesis signer's grants stop counting: its member and name
	// records are dropped and its own Noise key barred.
	step(testNow, retire(t, b, a, network, 20, ab, ac))
	// What it signs later is taken, as it is still an ever-owner, but
	// counts for nothing.
	step(testNow, memberA, ad, env(a, 6, 21, a), env(d, 1, 22, phone))
	// Its owner-remove still counts, as every removal does.
	step(testNow, env(a, 4, 23, c))
	start("genesis-retire-before-its-owner-adds")
	step(testNow, retire(t, b, a, network, 20, ab, ac), ac, genesis, ab)
	start("genesis-retire-conflicting-pins-orphan")
	step(testNow, genesis, ab, ac, retire(t, b, a, network, 20, ab, ac))
	// A stolen genesis key adds d, which pins only its own owner-add:
	// no owner-add is pinned by both, and no owner is left.
	step(testNow, ad, retire(t, d, a, network, 21, ad))
	start("genesis-retire-wider-pins-intersect")
	step(testNow, genesis, ab, ac, ad, retire(t, d, a, network, 21, ab, ac, ad))
	step(testNow, retire(t, b, a, network, 20, ab, ac))
	start("genesis-retire-equivocation-orphans")
	step(testNow, genesis, ab, ac, ad, retire(t, b, a, network, 20, ab, ac))
	step(testNow, env(c, 4, 21, b))
	// b, removed, signs another genesis-retire pinning d: two of b's
	// cannot be told apart, so b's pins count as none.
	step(testNow, retire(t, b, a, network, 22, ad))
	step(testNow, retire(t, b, a, network, 23, ad, ab))
	start("genesis-retire-higher-owner-add-unroots")
	step(testNow, genesis, ab, ac, retire(t, b, a, network, 20, ab, ac))
	stolen := payload(addKind, 30, b)
	stolen.SubjectNoiseKey = phone.noise[:]
	step(testNow, signed(t, a, network, stolen))
	start("genesis-retire-by-removed-owner")
	step(testNow, genesis, ab, ac, env(a, 4, 7, c))
	step(testNow, retire(t, c, a, network, 20, ac))
	start("genesis-retire-keeps-removed-owner-blocked")
	step(testNow, genesis, ab, ac, env(a, 4, 7, c), env(b, 1, 8, c))
	step(testNow, retire(t, b, a, network, 20, ab))
	start("genesis-retire-over-hostile-records")
	// A name and a removed owner's revoke at the greatest seq, and members
	// whose seq lies ahead of the clock, by 2 s and by a year: the
	// retirement b signs (RetireGrants, SignGrants) still takes effect,
	// carrying the name and the members over.
	hostileName := payload(networkKind, 0, a)
	hostileName.Seq = MaxInteger
	hostileRevoke := payload(revokeKind, 0, unknown)
	hostileRevoke.Seq = MaxInteger
	lifetime := uint64(MaxMemberLifetime.Milliseconds())
	skewed := payload(memberKind, 2000, phone)
	skewed.ExpiresMs = skewed.Seq + lifetime
	ahead := payload(memberKind, 365*24*3600*1000, phone2)
	ahead.ExpiresMs = ahead.Seq + lifetime - 1
	step(testNow, genesis, ab, ac, env(a, 4, 7, c), signed(t, a, network, hostileName), signed(t, c, network, hostileRevoke), signed(t, a, network, skewed), signed(t, a, network, ahead))
	grants, err := s.RetireGrants(b.pub, testNow)
	if err != nil {
		t.Fatal(err)
	}
	retirement, _, err := SignGrants(b.priv, network, grants, 0, testNow)
	if err != nil {
		t.Fatal(err)
	}
	step(testNow, retirement...)
	start("genesis-retire-refused-forms")
	step(testNow, genesis, ab)
	step(testNow, retire(t, a, a, network, 20, ab), env(b, 4, 21, a))
	return f
}

func testMergeVectors(t *testing.T, file string, least int) {
	var f mergeFile
	readVector(t, file, &f)
	network := [32]byte(unhex(t, f.NetworkID))
	queries := make([][32]byte, 0, len(f.Keys))
	for _, k := range f.Keys {
		queries = append(queries, [32]byte(unhex(t, k.Noise)))
	}
	if len(f.Scenarios) < least {
		t.Fatal("missing merge scenarios")
	}
	for _, scenario := range f.Scenarios {
		t.Run(scenario.Name, func(t *testing.T) {
			s := New(network)
			for i, st := range scenario.Steps {
				envs := make([][]byte, 0, len(st.Apply))
				for _, b := range st.Apply {
					envs = append(envs, unhex(t, b))
				}
				now := time.UnixMilli(st.Now)
				r, err := s.Apply(envs, now)
				t.Run(time.UnixMilli(int64(i)).Format("05.000"), func(t *testing.T) { equalVector(t, snapshot(s, r, err, now, queries), st.Expect) })
			}
		})
	}
}
