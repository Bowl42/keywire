package roster

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

const (
	memberKind  = wirepb.RecordKind_RECORD_KIND_MEMBER
	revokeKind  = wirepb.RecordKind_RECORD_KIND_REVOKE
	addKind     = wirepb.RecordKind_RECORD_KIND_OWNER_ADD
	removeKind  = wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE
	nodeKind    = wirepb.RecordKind_RECORD_KIND_NODE
	networkKind = wirepb.RecordKind_RECORD_KIND_NETWORK
	retireKind  = wirepb.RecordKind_RECORD_KIND_GENESIS_RETIRE
	serviceKind = wirepb.RecordKind_RECORD_KIND_SERVICE
)

var testNow = time.UnixMilli(1800000000000)

type identity struct {
	name  string
	seed  [32]byte
	pub   [32]byte
	noise [32]byte
	node  [NodeIDSize]byte
	priv  ed25519.PrivateKey
}

func device(name string) identity {
	seed := sha256.Sum256([]byte(name))
	priv := ed25519.NewKeyFromSeed(seed[:])
	node := sha256.Sum256([]byte("node:" + name))
	return identity{name: name, seed: seed, pub: [32]byte(priv[32:]), noise: sha256.Sum256([]byte("noise:" + name)),
		node: [NodeIDSize]byte(node[:NodeIDSize]), priv: priv}
}

func hx(b []byte) string { return hex.EncodeToString(b) }
func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func codeOf(err error) Code {
	if err == nil {
		return ""
	}
	var e *Error
	if !errors.As(err, &e) {
		panic(err)
	}
	return e.Code
}

func payload(kind wirepb.RecordKind, seq uint64, subject identity) *wirepb.RecordPayload {
	p := &wirepb.RecordPayload{Kind: kind, Seq: testSeq(seq)}
	switch kind {
	case memberKind:
		p.SubjectNoiseKey = subject.noise[:]
		p.Name = subject.name
		p.ExpiresMs = uint64(testNow.Add(time.Hour).UnixMilli())
	case serviceKind:
		p.SubjectNoiseKey = subject.noise[:]
		p.SubjectSigningKey = subject.pub[:]
		p.Name = subject.name
		p.NodeId = subject.node[:]
		p.ExpiresMs = uint64(testNow.Add(time.Hour).UnixMilli())
		p.App = "example.files"
	case revokeKind:
		p.SubjectNoiseKey = subject.noise[:]
	case addKind:
		p.SubjectSigningKey = subject.pub[:]
		p.SubjectNoiseKey = subject.noise[:]
		p.Name = subject.name
		p.NodeId = subject.node[:]
	case removeKind:
		p.SubjectSigningKey = subject.pub[:]
	case nodeKind:
		p.Name = subject.name
		p.Endpoints = []string{"wss://" + subject.name + ".example:8443/ws"}
	case networkKind:
		p.Name = subject.name
	case retireKind:
		p.SubjectSigningKey = subject.pub[:]
		p.PinnedOwnerAdds = [][]byte{bytes.Repeat([]byte{0x11}, 32)}
	}
	return p
}

// retire is subject's genesis-retire pinning the owner-adds envs, as
// signer signs it.
func retire(t testing.TB, signer, subject identity, network [32]byte, seq uint64, envs ...[]byte) []byte {
	t.Helper()
	p := payload(retireKind, seq, subject)
	p.PinnedOwnerAdds = pinsOf(envs...)
	return signed(t, signer, network, p)
}

// pinsOf are the record ids of envs in ascending order.
func pinsOf(envs ...[]byte) [][]byte {
	pins := make([][]byte, 0, len(envs))
	for _, env := range envs {
		id := sha256.Sum256(env)
		pins = append(pins, id[:])
	}
	slices.SortFunc(pins, bytes.Compare)
	return pins
}

func testSeq(offset uint64) uint64 { return uint64(testNow.UnixMilli()) + offset }

func signed(t testing.TB, signer identity, network [32]byte, p *wirepb.RecordPayload) []byte {
	t.Helper()
	b, err := Sign(signer.priv, network, p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func encoded(p *wirepb.RecordPayload) []byte {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(p)
	if err != nil {
		panic(err)
	}
	return b
}

func applyOK(t testing.TB, s *State, now time.Time, envs ...[]byte) Result {
	t.Helper()
	r, err := s.Apply(envs, now)
	if err != nil {
		t.Fatal(err)
	}
	for i, input := range r.Results {
		if !input.Accepted {
			t.Fatalf("input %d: %s", i, input.Code)
		}
	}
	return r
}

func newGenesis(t testing.TB) (*State, identity, [32]byte, []byte) {
	t.Helper()
	a := device("node-a")
	network := NetworkID(a.pub)
	env := signed(t, a, network, payload(addKind, 1, a))
	s := New(network)
	applyOK(t, s, testNow, env)
	return s, a, network, env
}

func chain(t testing.TB, depth int) (*State, []identity, [32]byte, [][]byte) {
	t.Helper()
	s, a, network, genesis := newGenesis(t)
	keys := []identity{a}
	records := [][]byte{genesis}
	for i := 1; i <= depth; i++ {
		next := device(fmt.Sprintf("node-%d", i))
		env := signed(t, keys[i-1], network, payload(addKind, uint64(i+1), next))
		applyOK(t, s, testNow, env)
		keys = append(keys, next)
		records = append(records, env)
	}
	return s, keys, network, records
}

func payloadKind(kind int) *wirepb.RecordPayload {
	return payload(wirepb.RecordKind(kind), 1, device("node-a"))
}
