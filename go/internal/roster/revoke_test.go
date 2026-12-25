package roster

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"
)

// olderRevoke is a revoke of subject by signer with a seq as low as there
// is, from 1 up, whose record id is lower than than's, or higher.
func olderRevoke(t testing.TB, signer identity, network [32]byte, subject identity, than []byte, lower bool) []byte {
	t.Helper()
	id := sha256.Sum256(than)
	for seq := uint64(1); seq < 100000; seq++ {
		p := payload(revokeKind, 0, subject)
		p.Seq = seq
		env := signed(t, signer, network, p)
		if other := sha256.Sum256(env); (bytes.Compare(other[:], id[:]) < 0) == lower {
			return env
		}
	}
	t.Fatal("no revoke with such a record id")
	return nil
}

// TestOlderRevokeReplacesNoNewer: of two revokes of a key a roster keeps the
// one with the higher seq, whichever has the lower record id or came first,
// and also if an owner since removed signed the other. The key stays out as
// long as the newer alone keeps it out.
func TestOlderRevokeReplacesNoNewer(t *testing.T) {
	_, a, network, genesis := newGenesis(t)
	b, phone := device("node-b"), device("phone-1")
	add, remove := signed(t, a, network, payload(addKind, 2, b)), signed(t, a, network, payload(removeKind, 3, b))
	p := payload(memberKind, 4, phone)
	p.ExpiresMs = p.Seq + uint64(MaxMemberLifetime.Milliseconds())
	member := signed(t, a, network, p)
	p = payload(revokeKind, 5, phone)
	newer := signed(t, a, network, p)
	dropped := time.UnixMilli(int64(p.Seq)).Add(RevokeRetention)

	// A guest roster holds no member record; a device's own roster may not
	// have it yet; or it does.
	rosters := map[string]struct {
		held  [][]byte
		apply func(s *State, envs [][]byte, now time.Time) (Result, error)
	}{
		"guest-roster":   {nil, (*State).ApplyRevocations},
		"without-member": {nil, (*State).Apply},
		"with-member":    {[][]byte{member}, (*State).Apply},
	}
	for name, r := range rosters {
		for _, removed := range []bool{false, true} {
			for _, lower := range []bool{true, false} {
				older := olderRevoke(t, b, network, phone, newer, lower)
				for order, batches := range map[string][][][]byte{
					"newer-first": {{newer}, {older}},
					"older-first": {{older}, {newer}},
					"together":    {{newer, older}},
				} {
					t.Run(fmt.Sprintf("%s/removed=%v/lower=%v/%s", name, removed, lower, order), func(t *testing.T) {
						s := New(network)
						envs := append([][]byte{genesis, add}, r.held...)
						if removed {
							envs = append(envs, remove)
						}
						apply := func(now time.Time, envs ...[]byte) {
							t.Helper()
							result, err := r.apply(s, envs, now)
							if err != nil {
								t.Fatal(err)
							}
							for i, in := range result.Results {
								if !in.Accepted {
									t.Fatalf("input %d: %s", i, in.Code)
								}
							}
						}
						apply(testNow, envs...)
						for _, batch := range batches {
							apply(testNow, batch...)
						}
						for _, now := range []time.Time{testNow, testNow.Add(MaxMemberLifetime - time.Hour), dropped.Add(-time.Millisecond)} {
							apply(now)
							if _, held := findRecord(s.records, sha256.Sum256(newer)); !held || countRevokes(s.records) != 1 {
								t.Errorf("%s on, the newer revoke is held: %v, of %d", now.Sub(testNow), held, countRevokes(s.records))
							}
							// The key comes with its member record, as a guest's
							// does; one long expired is refused.
							judged := s.Clone()
							if _, err := judged.Apply([][]byte{member}, now); err != nil {
								t.Fatal(err)
							}
							if _, _, ok := judged.Admit(phone.noise, now); ok {
								t.Errorf("%s on, the revoked key is admitted", now.Sub(testNow))
							}
						}
						apply(dropped)
						if n := countRevokes(s.records); n != 0 {
							t.Errorf("%d revokes are held past their retention", n)
						}
					})
				}
			}
		}
	}
}
