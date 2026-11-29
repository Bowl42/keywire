package roster

import (
	"bytes"
	"crypto/sha256"
	"testing"
	"time"
)

func TestRetentionPerSubjectAndSigner(t *testing.T) {
	s, a, network, genesis := newGenesis(t)
	b, phone := device("node-b"), device("phone-1")
	ab := signed(t, a, network, payload(addKind, 2, b))
	abNew := signed(t, a, network, payload(addKind, 3, b))
	memberA := signed(t, a, network, payload(memberKind, 4, phone))
	memberB := signed(t, b, network, payload(memberKind, 5, phone))
	nodeOld := signed(t, a, network, payload(nodeKind, 6, a))
	nodeNew := signed(t, a, network, payload(nodeKind, 7, a))
	revokeA := signed(t, a, network, payload(revokeKind, 8, phone))
	revokeB := signed(t, b, network, payload(revokeKind, 9, phone))
	removeA := signed(t, a, network, payload(removeKind, 10, b))
	removeB := signed(t, b, network, payload(removeKind, 11, b))
	applyOK(t, s, testNow, ab, abNew, memberA, memberB, nodeOld, nodeNew, revokeA, revokeB, removeA, removeB)
	lowest := func(a, b []byte) []byte {
		x, y := sha256.Sum256(a), sha256.Sum256(b)
		if bytes.Compare(x[:], y[:]) < 0 {
			return a
		}
		return b
	}
	// Removing b drops b's member but keeps a revocation even if b signed it.
	expected := [][]byte{genesis, abNew, memberA, nodeNew, lowest(revokeA, revokeB), lowest(removeA, removeB)}
	ids := make(map[[32]byte]bool)
	for _, env := range expected {
		ids[sha256.Sum256(env)] = true
	}
	if len(s.records) != len(ids) {
		t.Fatalf("retained %d, want %d", len(s.records), len(ids))
	}
	for _, r := range s.records {
		if !ids[r.id] {
			t.Fatalf("unexpected retained record %x", r.id)
		}
	}
}

func TestMemberRetentionBoundary(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	p := payload(memberKind, 2, device("phone-1"))
	p.ExpiresMs = uint64(testNow.Add(-MemberRetention).UnixMilli())
	applyOK(t, s, testNow, signed(t, a, network, p))
	if len(s.records) != 2 {
		t.Fatal("dropped member exactly seven days old")
	}
	applyOK(t, s, testNow.Add(time.Millisecond))
	if len(s.records) != 1 {
		t.Fatal("retained member older than seven days")
	}
}

func TestUnreferencedRevokeRetentionBoundary(t *testing.T) {
	for _, delta := range []time.Duration{-time.Millisecond, 0, time.Millisecond} {
		t.Run(delta.String(), func(t *testing.T) {
			s, a, network, _ := newGenesis(t)
			p := payload(revokeKind, 2, device("phone-1"))
			env := signed(t, a, network, p)
			applyOK(t, s, testNow, env)
			now := time.UnixMilli(int64(p.Seq)).Add(RevokeRetention + delta)
			applyOK(t, s, now)
			_, retained := findRecord(s.records, sha256.Sum256(env))
			if retained != (delta < 0) {
				t.Fatalf("revoke retained = %v at %s", retained, delta)
			}
		})
	}
}

func TestOldRevokeRetainedBySubject(t *testing.T) {
	for _, kind := range []int{1, 3} {
		t.Run(payloadKind(kind).Kind.String(), func(t *testing.T) {
			s, a, network, _ := newGenesis(t)
			subject := device("node-b")
			p := payload(revokeKind, 2, subject)
			env := signed(t, a, network, p)
			now := time.UnixMilli(int64(p.Seq)).Add(RevokeRetention + time.Millisecond)
			reference := payloadKind(kind)
			reference = payload(reference.Kind, 3, subject)
			reference.Seq = uint64(now.UnixMilli())
			if reference.Kind == memberKind {
				reference.ExpiresMs = uint64(now.Add(time.Hour).UnixMilli())
			}
			applyOK(t, s, now, env, signed(t, a, network, reference))
			if _, retained := findRecord(s.records, sha256.Sum256(env)); !retained {
				t.Fatal("referenced revoke was dropped")
			}
			if _, _, ok := s.Admit(subject.noise, now); ok {
				t.Fatal("revoked subject admitted")
			}
		})
	}
}

func TestSupersededOwnerNoiseDoesNotRetainOldRevoke(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	b := device("node-b")
	p := payload(revokeKind, 2, b)
	revoke := signed(t, a, network, p)
	applyOK(t, s, testNow, signed(t, a, network, payload(addKind, 3, b)), revoke)
	newer := payload(addKind, 4, b)
	noise := device("node-b-new").noise
	newer.SubjectNoiseKey = noise[:]
	now := time.UnixMilli(int64(p.Seq)).Add(RevokeRetention)
	applyOK(t, s, now, signed(t, a, network, newer))
	if _, retained := findRecord(s.records, sha256.Sum256(revoke)); retained {
		t.Fatal("superseded owner Noise key retained revoke")
	}
	if _, _, ok := s.Admit(noise, now); !ok {
		t.Fatal("new owner Noise key not admitted")
	}
}

func TestRemovedOwnerRetainsOwnerAdds(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	b, c, phone := device("node-b"), device("node-c"), device("phone-1")
	descendant := signed(t, b, network, payload(addKind, 3, c))
	member := signed(t, b, network, payload(memberKind, 4, phone))
	node := signed(t, b, network, payload(nodeKind, 5, b))
	applyOK(t, s, testNow, signed(t, a, network, payload(addKind, 2, b)), descendant, member, node)
	applyOK(t, s, testNow, signed(t, a, network, payload(removeKind, 6, b)))
	if _, retained := findRecord(s.records, sha256.Sum256(descendant)); !retained {
		t.Fatal("removed signer erased descendant owner-add")
	}
	for _, env := range [][]byte{member, node} {
		if _, retained := findRecord(s.records, sha256.Sum256(env)); retained {
			t.Fatal("removed signer's member or node grant retained")
		}
	}
	if !s.graph.ever[c.pub] || s.graph.active[c.pub] {
		t.Fatal("descendant standing changed incorrectly")
	}
}
