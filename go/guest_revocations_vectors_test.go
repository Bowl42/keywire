package keywire

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

type revocationSetVector struct {
	Name        string   `json:"name"`
	Network     string   `json:"network"`
	Now         int64    `json:"now_ms"`
	Records     []string `json:"records"`
	Revocations []string `json:"revocations"`
	Batches     []string `json:"batches"`
}

type revocationMergeVector struct {
	Name        string   `json:"name"`
	Network     string   `json:"network"`
	Now         int64    `json:"now_ms"`
	GuestRoster []string `json:"guest_roster"`
	Message     string   `json:"message"`
	Accepted    bool     `json:"accepted"`
	Code        string   `json:"code"`
	Credentials []string `json:"credentials"`
	Remote      string   `json:"remote_static"`
	Admitted    bool     `json:"admitted"`
}

type revocationVectors struct {
	Sets   []revocationSetVector   `json:"sets"`
	Merges []revocationMergeVector `json:"merges"`
}

func hexAll(records [][]byte) []string {
	out := make([]string, len(records))
	for i, r := range records {
		out[i] = guestHex(r)
	}
	return out
}

// revocationVectorNet signs the records of a synthetic guest Network.
type revocationVectorNet struct {
	t       *testing.T
	id      NetworkID
	genesis Signer
	seq     uint64
	domain  Domain
}

func (v *revocationVectorNet) sign(s Signer, p *wirepb.RecordPayload) []byte {
	v.t.Helper()
	v.seq++
	p.Seq = v.seq
	b, err := roster.Sign(s.private, [32]byte(v.id), p, v.domain)
	if err != nil {
		v.t.Fatal(err)
	}
	return b
}

func (v *revocationVectorNet) ownerAdd(by Signer, owner Signer, seed byte) []byte {
	pub, noise := owner.Public(), guestKey(seed).Public
	return v.sign(by, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_OWNER_ADD, SubjectNoiseKey: noise[:], SubjectSigningKey: pub[:], Name: "Synthetic owner", NodeId: []byte{seed, 15: 1}})
}

func (v *revocationVectorNet) member(by Signer, key Key, now time.Time) []byte {
	return v.sign(by, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_MEMBER, SubjectNoiseKey: key[:], Name: "Synthetic member", ExpiresMs: uint64(now.Add(time.Hour).UnixMilli())})
}

func (v *revocationVectorNet) revoke(by Signer, key Key) []byte {
	return v.sign(by, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_REVOKE, SubjectNoiseKey: key[:]})
}

// olderRevoke is a revoke of key with a seq as low as there is, from 1 up,
// whose record id is lower than than's.
func (v *revocationVectorNet) olderRevoke(by Signer, key Key, than []byte) []byte {
	v.t.Helper()
	return lowerRevoke(v.t, by, v.id, v.domain, key, than)
}

func (v *revocationVectorNet) remove(by Signer, owner Signer) []byte {
	pub := owner.Public()
	return v.sign(by, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE, SubjectSigningKey: pub[:]})
}

func newRevocationVectorNet(t *testing.T, seed byte, now time.Time, ds ...Domain) *revocationVectorNet {
	signer := NewSigner([32]byte{seed})
	d := Domain{}
	if len(ds) != 0 {
		d = ds[0]
	}
	return &revocationVectorNet{t: t, id: GenesisNetwork(signer.Public(), d), genesis: signer, seq: uint64(now.UnixMilli()) - 100000, domain: d}
}

func encodeRevocationMessage(t *testing.T, records [][]byte) []byte {
	t.Helper()
	b, err := proto.Marshal(&wirepb.GuestRevocations{Records: records})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// judgeRevocationVector runs a merge vector as the Node does: the message
// read as one batch, merged into the guest roster, and the credentials
// judged against the result.
func judgeRevocationVector(t *testing.T, v revocationMergeVector) (accepted bool, code string, admitted bool) {
	t.Helper()
	now := time.UnixMilli(v.Now)
	id := NetworkID(guestUnhex(t, v.Network))
	held := make([][]byte, len(v.GuestRoster))
	for i, r := range v.GuestRoster {
		held[i] = guestUnhex(t, r)
	}
	state, _, err := roster.RestoreRevocations([32]byte(id), held, now)
	if err != nil {
		t.Fatalf("%s: guest roster: %v", v.Name, err)
	}
	g := &guestRosters{store: MemoryGuestRosterStore(), max: 64, now: func() time.Time { return now }, networks: map[NetworkID]*guestRoster{}}
	e := &guestRoster{id: id, saved: true, users: 1, state: state}
	message := guestUnhex(t, v.Message)
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(message)))
	records, err := readRevocations(bytes.NewReader(append(frame, message...)))
	if err != nil {
		code = "decode"
	} else if _, err := g.apply(e, records); err != nil {
		code = err.(*guestRosterError).code
	} else {
		accepted = true
	}
	credentials := make([][]byte, len(v.Credentials))
	for i, r := range v.Credentials {
		credentials[i] = guestUnhex(t, r)
	}
	ok := e.admits(credentials, Key(guestUnhex(t, v.Remote)), now)
	return accepted, code, ok
}

func TestRevocationVectors(t *testing.T) {
	now := time.UnixMilli(1900000000000)
	n := newRevocationVectorNet(t, 110, now)
	second, third := NewSigner([32]byte{111}), NewSigner([32]byte{112})
	device, other := guestKey(113).Public, guestKey(114).Public
	genesis := n.ownerAdd(n.genesis, n.genesis, 110)
	addSecond := n.ownerAdd(n.genesis, second, 111)
	memberBySecond := n.member(second, device, now)
	revokeOther := n.revoke(second, other)
	addThird := n.ownerAdd(second, third, 112)
	removeThird := n.remove(n.genesis, third)
	node := n.sign(n.genesis, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_NODE, Name: "Synthetic owner"})
	var vectors revocationVectors
	addSet := func(name string, network NetworkID, records [][]byte) {
		state, _, err := roster.Restore([32]byte(network), records, now)
		if err != nil {
			t.Fatal(err)
		}
		set := state.Revocations(true)
		var batches []string
		for _, b := range revocationBatches(set) {
			batches = append(batches, guestHex(encodeRevocationMessage(t, b)))
		}
		vectors.Sets = append(vectors.Sets, revocationSetVector{name, guestHex(network[:]), now.UnixMilli(), hexAll(records), hexAll(set), batches})
	}
	addSet("owners, a member, a revoke, an owner-remove and a node record", n.id, [][]byte{node, removeThird, revokeOther, memberBySecond, addThird, addSecond, genesis})
	many := newRevocationVectorNet(t, 120, now)
	records := [][]byte{many.ownerAdd(many.genesis, many.genesis, 120)}
	for i := range 500 {
		records = append(records, many.revoke(many.genesis, Key{byte(i), byte(i >> 8), 31: 1}))
	}
	addSet("500 revokes in two batches", many.id, records)

	credentials := [][]byte{memberBySecond, addSecond, genesis}
	base := [][]byte{genesis, addSecond}
	addMerge := func(name string, held [][]byte, message []byte, accepted bool, code string, admitted bool) {
		v := revocationMergeVector{name, guestHex(n.id[:]), now.UnixMilli(), hexAll(held), guestHex(message), accepted, code, hexAll(credentials), guestHex(device[:]), admitted}
		vectors.Merges = append(vectors.Merges, v)
	}
	msg := func(records ...[]byte) []byte { return encodeRevocationMessage(t, records) }
	flipped := bytes.Clone(revokeOther)
	flipped[len(flipped)-1] ^= 1
	foreign := newRevocationVectorNet(t, 130, now)
	otherDomain, err := NewDomain("example.test")
	if err != nil {
		t.Fatal(err)
	}
	domained := newRevocationVectorNet(t, 110, now, otherDomain)
	addMerge("nothing new", base, msg(genesis), true, "", true)
	addMerge("a revoke of another key", base, msg(revokeOther), true, "", true)
	addMerge("a revoke of the device", base, msg(n.revoke(n.genesis, device)), true, "", false)
	addMerge("the removal of its owner", base, msg(n.remove(n.genesis, second)), true, "", false)
	addMerge("an owner-add and its owner's revoke in one batch", [][]byte{genesis}, msg(n.revoke(third, device), addThird, addSecond), true, "", false)
	addMerge("a flipped byte refuses the whole batch", base, msg(n.revoke(n.genesis, device), flipped), false, "signature", true)
	addMerge("a member record", base, msg(n.revoke(n.genesis, device), memberBySecond), false, "kind", true)
	addMerge("a node record", base, msg(node), false, "kind", true)
	addMerge("a record of another Network", base, msg(foreign.revoke(foreign.genesis, device)), false, "signature", true)
	addMerge("a record of another domain", base, msg(domained.revoke(domained.genesis, device)), false, "signature", true)
	addMerge("a signer whose owner-add comes later", base, msg(n.revoke(third, device)), false, "not_owner", true)
	tooMany := make([][]byte, 513)
	for i := range tooMany {
		tooMany[i] = make([]byte, roster.MinEnvelopeSize)
	}
	addMerge("513 records", base, msg(tooMany...), false, "decode", true)
	addMerge("a record of 1537 bytes", base, msg(make([]byte, 1537)), false, "decode", true)
	addMerge("a record of 97 bytes", base, msg(make([]byte, 97)), false, "decode", true)
	addMerge("no record", base, nil, false, "decode", true)
	unknown := protowire.AppendTag(msg(revokeOther), 2, protowire.VarintType)
	addMerge("an unknown field", base, protowire.AppendVarint(unknown, 1), false, "decode", true)
	big := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), make([]byte, 65537-4))
	addMerge("a message of 65537 bytes", base, big, false, "decode", true)
	// The genesis owner retired by the second, which pins its own
	// owner-add: the device the second admitted stays admitted.
	pinned := sha256.Sum256(addSecond)
	genesisKey := n.genesis.Public()
	retirement := func(by Signer) []byte {
		return n.sign(by, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_GENESIS_RETIRE, SubjectSigningKey: genesisKey[:], PinnedOwnerAdds: [][]byte{pinned[:]}})
	}
	retire := retirement(second)
	addSet("a genesis-retire after the owner-removes", n.id, [][]byte{retire, removeThird, revokeOther, memberBySecond, addThird, addSecond, genesis})
	addMerge("a genesis-retire keeping the device's owner", base, msg(retire), true, "", true)
	addMerge("a genesis-retire before its pinned owner-add", [][]byte{genesis}, msg(retire, addSecond), true, "", true)
	addMerge("the genesis retiring itself", base, msg(retirement(n.genesis)), false, "genesis", true)
	// Its removals still count, as every owner's do.
	addMerge("the retired genesis removing the device's owner", [][]byte{genesis, addSecond, retire}, msg(n.remove(n.genesis, second)), true, "", false)
	// The latest revoke of a key is kept: an older one of a lower record id,
	// dropped at once by its age, does not take its place.
	revokeDevice := n.revoke(n.genesis, device)
	addMerge("an older revoke of the revoked device", append(slices.Clone(base), revokeDevice), msg(n.olderRevoke(second, device, revokeDevice)), true, "", false)
	addMerge("an older revoke of the revoked device by a removed owner", append(slices.Clone(base), addThird, removeThird, revokeDevice), msg(n.olderRevoke(third, device, revokeDevice)), true, "", false)
	for _, v := range vectors.Merges {
		accepted, code, admitted := judgeRevocationVector(t, v)
		if accepted != v.Accepted || code != v.Code || admitted != v.Admitted {
			t.Fatalf("%s: accepted %v code %q admitted %v", v.Name, accepted, code, admitted)
		}
	}
	for _, v := range vectors.Sets {
		if len(v.Revocations) == 0 {
			t.Fatal("an empty set")
		}
	}
	if len(vectors.Sets[1].Batches) != 2 {
		t.Fatalf("500 revokes in %d batches", len(vectors.Sets[1].Batches))
	}
	guestVectorFile(t, "revocations", vectors)
}
