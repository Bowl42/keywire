package roster

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/wirepb"
)

const testDay = 24 * time.Hour

// hiddenGrant is what signer grants subject for ten days, as change makes it.
func hiddenGrant(t *testing.T, signer identity, network [32]byte, kind wirepb.RecordKind, subject identity, change func(*wirepb.RecordPayload)) []byte {
	t.Helper()
	p := payload(kind, 0, subject)
	p.ExpiresMs = p.Seq + uint64((10 * testDay).Milliseconds())
	if change != nil {
		change(p)
	}
	return signed(t, signer, network, p)
}

// staysOpen checks that what s holds never holds off what takes a key away
// at now: a revoke, the removal of target, or its retirement, and that the
// roster opens again.
func staysOpen(t *testing.T, s *State, signer, target identity, now time.Time) {
	t.Helper()
	c := s.Clone()
	revoke := payload(revokeKind, uint64(now.Sub(testNow).Milliseconds()), device("lost"))
	if _, err := c.Apply([][]byte{signed(t, signer, s.network, revoke)}, now); err != nil || !c.Revoked(device("lost").noise) {
		t.Errorf("%v on: a key cannot be revoked: %v", now.Sub(testNow), err)
	}
	c = s.Clone()
	envs, _ := carryOver(t, c, signer, target, now)
	if _, err := c.ApplyWhole(envs, now); err != nil || c.graph.active[target.pub] {
		t.Errorf("%v on: the owner cannot be removed: %v", now.Sub(testNow), err)
	}
	restored, _, err := Restore(s.network, s.Records(), now)
	if err != nil {
		t.Errorf("%v on: the roster does not open: %v", now.Sub(testNow), err)
		return
	}
	for name, s := range map[string]*State{"removed": c, "opened": restored} {
		if services, members := len(s.Services(now)), len(s.Members(now)); services > MaxServices || members > MaxMembers {
			t.Errorf("%v on, %s: %d services and %d members", now.Sub(testNow), name, services, members)
		}
	}
}

// TestHiddenGrantsTakeRoom: members and services that are not admitted now,
// but would be once time passes or an owner is removed, are refused past the
// limit as those admitted are. Were they not, the roster would pass it on its
// own, and from then on refuse every merge, revokes and removals included.
func TestHiddenGrantsTakeRoom(t *testing.T) {
	const life = MaxServiceLifetime + MemberRetention
	a, b, c := device("node-a"), device("node-b"), device("node-c")
	network := NetworkID(a.pub)
	// lapsed is a service record that expired long ago and that retention
	// drops in an hour.
	lapsed := func(p *wirepb.RecordPayload) {
		p.Seq, p.ExpiresMs = uint64(testNow.Add(time.Hour-life).UnixMilli()), 1
	}
	dropped := testNow.Add(time.Hour)
	key := func(name string, i int) identity { return device(fmt.Sprintf("%s-%d", name, i)) }
	ownerNodeID := func(target identity) func(int) [][]byte {
		return func(i int) [][]byte {
			return [][]byte{hiddenGrant(t, target, network, serviceKind, key("files", i), func(p *wirepb.RecordPayload) {
				if i == 0 {
					p.NodeId = target.node[:]
				}
			})}
		}
	}
	for name, tc := range map[string]struct {
		target identity
		limit  int
		grant  func(i int) [][]byte
	}{
		"behind the NodeID of a lapsed service": {b, MaxServices, func(i int) [][]byte {
			old := key("old", i)
			return [][]byte{
				hiddenGrant(t, b, network, serviceKind, old, lapsed),
				hiddenGrant(t, b, network, serviceKind, key("files", i), func(p *wirepb.RecordPayload) { p.NodeId = old.node[:] }),
			}
		}},
		"behind the NodeID of an owner":          {b, MaxServices, ownerNodeID(b)},
		"behind the NodeID of the genesis owner": {a, MaxServices, ownerNodeID(a)},
		"behind records of an owner too far ahead": {b, MaxServices, func(i int) [][]byte {
			files, ahead := key("files", i), uint64((9 * testDay).Milliseconds())
			return [][]byte{
				hiddenGrant(t, c, network, serviceKind, files, func(p *wirepb.RecordPayload) { p.Seq += ahead }),
				hiddenGrant(t, b, network, serviceKind, files, func(p *wirepb.RecordPayload) { p.Seq, p.ExpiresMs = p.Seq+ahead+1, 1 }),
			}
		}},
		"members behind the Noise key of a lapsed service": {b, MaxMembers, func(i int) [][]byte {
			phone := key("phone", i)
			return [][]byte{
				hiddenGrant(t, b, network, serviceKind, phone, lapsed),
				hiddenGrant(t, b, network, memberKind, phone, nil),
			}
		}},
	} {
		signer := a
		if tc.target.pub == a.pub {
			signer = b
		}
		for _, n := range []int{tc.limit, tc.limit + 1} {
			t.Run(fmt.Sprintf("%s/%d", name, n), func(t *testing.T) {
				s := New(network)
				applyOK(t, s, testNow, signed(t, a, network, payload(addKind, 1, a)), signed(t, a, network, payload(addKind, 2, b)), signed(t, a, network, payload(addKind, 3, c)))
				var envs [][]byte
				for i := range n {
					envs = append(envs, tc.grant(i)...)
				}
				before := len(s.records)
				if _, err := s.ApplyWhole(envs, testNow); (codeOf(err) == CodeLimit) != (n > tc.limit) {
					t.Errorf("%d were taken with %v", n, err)
				} else if err != nil && len(s.records) != before {
					t.Error("a refused merge changed the roster")
				}
				for _, d := range []time.Duration{-time.Millisecond, 0, time.Millisecond} {
					staysOpen(t, s, signer, tc.target, dropped.Add(d))
				}
			})
		}
	}
}

// TestCrowdedRosterStaysOpen: a roster stored with more members than a merge
// takes, by a clock ahead of this one or an earlier version, opens, and takes
// what takes a key away and what adds no member, but no member more.
func TestCrowdedRosterStaysOpen(t *testing.T) {
	_, a, network, genesis := newGenesis(t)
	b := device("node-b")
	envs := [][]byte{genesis, signed(t, a, network, payload(addKind, 2, b))}
	for i := range MaxMembers + 2 {
		envs = append(envs, signed(t, b, network, payload(memberKind, 3, device(fmt.Sprintf("phone-%d", i)))))
	}
	s, _, err := Restore(network, envs, testNow)
	if err != nil {
		t.Fatalf("the roster does not open: %v", err)
	}
	expectLimit(t, s, signed(t, a, network, payload(memberKind, 4, device("one-more"))))
	applyOK(t, s, testNow, signed(t, a, network, payload(memberKind, 4, device("phone-0"))), signed(t, a, network, payload(serviceKind, 5, device("files-1"))))
	applyOK(t, s, testNow, signed(t, a, network, payload(revokeKind, 6, device("phone-0"))))
	if n := len(s.Members(testNow)); n != MaxMembers+1 {
		t.Fatalf("%d members", n)
	}
	removal, _ := carryOver(t, s, a, b, testNow)
	applyWhole(t, s, removal)
	if n := len(s.Members(testNow)); s.graph.active[b.pub] || n != MaxMembers+1 {
		t.Fatalf("%d members after the removal", n)
	}
}

// TestRoomOnlyShrinks holds what the limits of members and services rest on:
// the count of them is never below those admitted, and no revoke, removal,
// retirement or time that passes makes it greater.
func TestRoomOnlyShrinks(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	owners := []identity{device("node-a"), device("node-b"), device("node-c"), device("node-d")}
	network := NetworkID(owners[0].pub)
	keys := append([]identity{}, owners...)
	for i := range 5 {
		keys = append(keys, device(fmt.Sprintf("key-%d", i)))
	}
	pick := func(from []identity) identity { return from[rng.IntN(len(from))] }
	grew, hidden := 0, 0
	for range 400 {
		s := New(network)
		now := testNow
		envs := [][]byte{signed(t, owners[0], network, payload(addKind, 1, owners[0]))}
		for i, o := range owners[1:] {
			envs = append(envs, signed(t, owners[rng.IntN(i+1)], network, payload(addKind, 2, o)))
		}
		applyOK(t, s, now, envs...)
		seq := func() uint64 {
			return uint64(now.UnixMilli() + rng.Int64N((62 * testDay).Milliseconds()) - (52 * testDay).Milliseconds())
		}
		for range 25 {
			p := payload([]wirepb.RecordKind{memberKind, serviceKind, serviceKind}[rng.IntN(3)], 0, pick(keys))
			noise, node := pick(keys), pick(keys)
			p.Seq, p.SubjectNoiseKey = seq(), noise.noise[:]
			p.ExpiresMs = p.Seq + uint64(rng.Int64N((31 * testDay).Milliseconds()))
			if p.Kind == serviceKind {
				p.NodeId = node.node[:]
			}
			if _, err := s.Apply([][]byte{signed(t, pick(owners), network, p)}, now); err != nil {
				t.Fatal(err)
			}
		}
		for range 8 {
			members, services := s.taken(now)
			admittedMembers, admittedServices := len(s.Members(now)), 0
			for _, v := range s.Services(now) {
				if !v.Conflict {
					admittedServices++
				}
			}
			if members < admittedMembers || services < admittedServices {
				t.Fatalf("%d members and %d services are counted, %d and %d admitted", members, services, admittedMembers, admittedServices)
			}
			var event string
			signer, target := pick(owners), pick(owners)
			switch rng.IntN(4) {
			case 0:
				event = "time"
				now = now.Add(time.Duration(rng.Int64N(int64(20 * testDay))))
				if _, err := s.Apply(nil, now); err != nil {
					t.Fatal(err)
				}
			case 1:
				event = "revoke"
				p := payload(revokeKind, 0, pick(keys))
				p.Seq = seq()
				applyOK(t, s, now, signed(t, signer, network, p))
			case 2:
				event = "owner-remove"
				p := payload(removeKind, 0, target)
				if target.pub == owners[0].pub {
					continue
				}
				applyOK(t, s, now, signed(t, signer, network, p))
			case 3:
				event = "removal"
				var grants []*wirepb.RecordPayload
				var err error
				if s.IsGenesis(target.pub) {
					grants, err = s.RetireGrants(signer.pub, now)
				} else {
					grants, err = s.RemovalGrants(signer.pub, target.pub, now)
					grants = append(grants, payload(removeKind, 0, target))
				}
				if err != nil {
					continue
				}
				envs, _, err := SignGrants(signer.priv, network, grants, s.SignerSeq(signer.pub), now)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := s.ApplyWhole(envs, now); err != nil {
					t.Fatal(err)
				}
			}
			m, v := s.taken(now)
			if m > members || v > services {
				t.Fatalf("%s: %d members and %d services became %d and %d", event, members, services, m, v)
			}
			// What the count is for: as many as are admitted may grow.
			admitted := 0
			for _, x := range s.Services(now) {
				if !x.Conflict {
					admitted++
				}
			}
			if admitted > admittedServices || len(s.Members(now)) > admittedMembers {
				grew++
			}
			if v > admitted {
				hidden++
			}
		}
	}
	if grew == 0 || hidden == 0 {
		t.Fatalf("nothing hidden came out: %d of %d", grew, hidden)
	}
}
