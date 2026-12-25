package keywire

import (
	"slices"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

func TestOpenRosterWholeStore(t *testing.T) {
	signers := []Signer{NewSigner([32]byte{1}), NewSigner([32]byte{2}), NewSigner([32]byte{3})}
	network := GenesisNetwork(signers[0].Public())
	var records [][]byte
	sign := func(s Signer, p *wirepb.RecordPayload) {
		t.Helper()
		env, err := roster.Sign(s.private, [32]byte(network), p)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, env)
	}
	for i, s := range signers {
		pub := s.Public()
		key, node := Key{byte(i + 1)}, NodeID{byte(i + 1)}
		sign(signers[0], &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_OWNER_ADD, Seq: uint64(rosterNow.UnixMilli() + int64(i)), SubjectNoiseKey: key[:], SubjectSigningKey: pub[:], Name: "Node", NodeId: node[:]})
	}
	for _, s := range signers {
		for i := range 180 {
			key := Key{byte(i), 1}
			sign(s, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_MEMBER, Seq: uint64(rosterNow.UnixMilli() + 10 + int64(i)), SubjectNoiseKey: key[:], Name: "Phone", ExpiresMs: uint64(rosterNow.Add(time.Hour).UnixMilli())})
		}
	}
	slices.Reverse(records)
	store := MemoryRosterStore()
	if err := store.Save(records); err != nil {
		t.Fatal(err)
	}
	r := openTestRoster(t, network, store)
	if len(r.Records()) != 543 || len(r.Members()) != 180 || len(r.Owners()) != 3 {
		t.Fatalf("restored %d records, %d members, %d owners", len(r.Records()), len(r.Members()), len(r.Owners()))
	}
}
