package roster

import (
	"fmt"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/wirepb"
)

// carryOver signs what removes target, or retires it as the genesis owner,
// as Roster.RemoveOwner does, and returns the highest seq that took.
func carryOver(t *testing.T, s *State, signer, target identity, now time.Time) ([][]byte, uint64) {
	t.Helper()
	var grants []*wirepb.RecordPayload
	var err error
	if s.IsGenesis(target.pub) {
		grants, err = s.RetireGrants(signer.pub, now)
	} else {
		grants, err = s.RemovalGrants(signer.pub, target.pub, now)
		grants = append(grants, &wirepb.RecordPayload{Kind: removeKind, SubjectSigningKey: target.pub[:]})
	}
	if err != nil {
		t.Fatal(err)
	}
	envs, last, err := SignGrants(signer.priv, s.network, grants, s.SignerSeq(signer.pub), now)
	if err != nil {
		t.Fatalf("the removal cannot be signed: %v", err)
	}
	return envs, last
}

// TestRemovalOverHostileSeq removes an owner, and retires the genesis one,
// where an owner that stays signed a service far ahead: the removal is
// signed, spends no more than MaxSeqLead of the signer's seqs, and carries
// over the services it can.
func TestRemovalOverHostileSeq(t *testing.T) {
	_, a, network, genesis := newGenesis(t)
	b, c, d := device("node-b"), device("node-c"), device("node-d")
	files, chat, far := device("files-1"), device("chat-1"), device("files-2")
	at := func(signer, subject identity, seq uint64) []byte {
		p := payload(serviceKind, 0, subject)
		p.Seq, p.ExpiresMs = seq, min(seq+uint64(time.Hour.Milliseconds()), MaxInteger)
		return signed(t, signer, network, p)
	}
	day := uint64((24 * time.Hour).Milliseconds())
	for name, target := range map[string]identity{"removed": b, "genesis": a} {
		for _, hostile := range []uint64{MaxInteger - 1, MaxInteger - 10, testSeq(365 * day)} {
			t.Run(fmt.Sprintf("%s/%d", name, hostile), func(t *testing.T) {
				s := New(network)
				applyOK(t, s, testNow, genesis, signed(t, a, network, payload(addKind, 1, b)), signed(t, a, network, payload(addKind, 2, c)), signed(t, a, network, payload(addKind, 3, d)),
					at(c, files, hostile), at(target, files, hostile+1),
					at(c, chat, testSeq(day)), at(target, chat, testSeq(2*day)),
					at(target, far, testSeq(5)))
				envs, last := carryOver(t, s, d, target, testNow)
				if limit := testSeq(uint64(MaxSeqLead.Milliseconds())); last > limit {
					t.Fatalf("the removal used seqs up to %d, past %d", last, limit)
				}
				applyOK(t, s, testNow, envs...)
				if s.graph.active[target.pub] {
					t.Fatal("the owner stayed")
				}
				signers := make(map[[32]byte][32]byte)
				for _, v := range s.Services(testNow) {
					signers[v.SigningKey] = v.Signer
				}
				if signers[files.pub] != c.pub || signers[chat.pub] != d.pub || signers[far.pub] != d.pub {
					t.Fatalf("the services are left as %+v", s.Services(testNow))
				}
				// The signer goes on: what it signs next stands.
				applyOK(t, s, testNow, signed(t, d, network, &wirepb.RecordPayload{Kind: revokeKind, Seq: NextSeq(last, testSeq(0)), SubjectNoiseKey: chat.noise[:]}))
				if !s.Revoked(chat.noise) {
					t.Fatal("the signer can sign no more")
				}
			})
		}
	}
}

// TestRemovalSkipsServicesPastRetention: a service record retention drops
// with the next merge is not carried over by a removal.
func TestRemovalSkipsServicesPastRetention(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	b := device("node-b")
	applyOK(t, s, testNow, signed(t, a, network, payload(addKind, 1, b)), signed(t, b, network, payload(serviceKind, 0, device("files-1"))))
	kept := testNow.Add(MaxServiceLifetime + MemberRetention)
	for at, want := range map[time.Time]int{kept: 1, kept.Add(time.Millisecond): 0} {
		if grants, err := s.RemovalGrants(a.pub, b.pub, at); err != nil || len(grants) != want {
			t.Errorf("%v after its seq %d grants, want %d: %v", at.Sub(testNow), len(grants), want, err)
		}
	}
}

// fullServices are service records of target, and of the owners before it,
// with node records of the services: as many as a roster holds.
func fullServices(t *testing.T, network [32]byte, owners ...identity) [][]byte {
	t.Helper()
	var envs [][]byte
	for i := range MaxServices {
		k := device(fmt.Sprintf("files-%d", i))
		for j, o := range owners {
			envs = append(envs, signed(t, o, network, payload(serviceKind, uint64(10+j), k)))
		}
		envs = append(envs, signed(t, k, network, payload(nodeKind, 20, k)))
	}
	return envs
}

func applyWhole(t *testing.T, s *State, envs [][]byte) {
	t.Helper()
	if result, err := s.ApplyWhole(envs, testNow); err != nil {
		t.Fatalf("%v: %+v", err, result.Results[len(envs)-1])
	}
}

// TestServicesLeaveRoomForRevokes fills a roster with all the records
// services may take: members are admitted and as many keys revoked as ever,
// and an owner that signed services is removed.
func TestServicesLeaveRoomForRevokes(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	b, c := device("node-b"), device("node-c")
	applyOK(t, s, testNow, signed(t, a, network, payload(addKind, 1, b)), signed(t, a, network, payload(addKind, 2, c)))
	applyWhole(t, s, fullServices(t, network, a, c, b))
	held := 0
	for _, r := range s.records {
		if r.p.Kind == serviceKind || r.p.Kind == nodeKind {
			held++
		}
	}
	if held != MaxServiceRecords {
		t.Fatalf("the services take %d records, not %d", held, MaxServiceRecords)
	}
	expectLimit(t, s, signed(t, b, network, payload(serviceKind, 30, device("one-more"))))
	var rest [][]byte
	for i := range MaxMembers {
		rest = append(rest, signed(t, b, network, payload(memberKind, 40, device(fmt.Sprintf("phone-%d", i)))))
	}
	for i := range MaxRevokes {
		rest = append(rest, signed(t, a, network, payload(revokeKind, 50, device(fmt.Sprintf("lost-%d", i)))))
	}
	applyWhole(t, s, rest)
	envs, _ := carryOver(t, s, a, b, testNow)
	applyWhole(t, s, envs)
	if s.graph.active[b.pub] || len(s.Services(testNow)) != MaxServices || len(s.Members(testNow)) != MaxMembers {
		t.Fatalf("%d services and %d members are left", len(s.Services(testNow)), len(s.Members(testNow)))
	}
}

// TestRemovalOfAnOwnerThatFilledServices removes an owner that took all the
// room services have with records that admit nothing: each gives the Noise
// key of a service another owner granted to one more signing key, and has
// expired, so that it counts toward no service.
func TestRemovalOfAnOwnerThatFilledServices(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	b, c, files := device("node-b"), device("node-c"), device("files-1")
	applyOK(t, s, testNow, signed(t, a, network, payload(addKind, 1, b)), signed(t, a, network, payload(addKind, 2, c)),
		signed(t, c, network, payload(serviceKind, 5000, files)))
	var envs [][]byte
	for i := range MaxServiceRecords - 1 {
		p := payload(serviceKind, 10, device(fmt.Sprintf("junk-%d", i)))
		p.SubjectNoiseKey, p.ExpiresMs = files.noise[:], 1
		envs = append(envs, signed(t, b, network, p))
	}
	applyWhole(t, s, envs)
	expectLimit(t, s, signed(t, a, network, payload(serviceKind, 30, device("one-more"))))
	applyOK(t, s, testNow, signed(t, a, network, payload(revokeKind, 31, device("lost"))))
	removal, _ := carryOver(t, s, a, b, testNow)
	applyWhole(t, s, removal)
	if v := s.Services(testNow); s.graph.active[b.pub] || len(v) != 1 || v[0].NoiseKey != files.noise || v[0].Signer != c.pub {
		t.Fatalf("the services are %+v", v)
	}
}
