package roster

import (
	"fmt"
	"reflect"
	"testing"
)

func fullRoster(t testing.TB) (*State, []identity, [32]byte, [][]byte) {
	t.Helper()
	a := device("node-a")
	network := NetworkID(a.pub)
	keys := []identity{a}
	envs := [][]byte{signed(t, a, network, payload(addKind, 1, a))}
	for i := 1; i < MaxOwners; i++ {
		k := device(fmt.Sprintf("node-%d", i))
		keys = append(keys, k)
		envs = append(envs, signed(t, a, network, payload(addKind, uint64(i+1), k)))
	}
	for i := 0; i < MaxRecords-MaxOwners; i++ {
		phone := device(fmt.Sprintf("phone-%d", i%64))
		envs = append(envs, signed(t, keys[i/64], network, payload(memberKind, uint64(i+100), phone)))
	}
	s := New(network)
	for start := 0; start < len(envs); start += MaxBatch {
		applyOK(t, s, testNow, envs[start:min(start+MaxBatch, len(envs))]...)
	}
	if len(s.records) != MaxRecords {
		t.Fatal("full roster did not retain 2048 records")
	}
	return s, keys, network, envs
}

func expectLimit(t *testing.T, s *State, envs ...[]byte) {
	t.Helper()
	before := s.Records()
	r, err := s.Apply(envs, testNow)
	if codeOf(err) != CodeLimit || r.Changed || !reflect.DeepEqual(before, s.Records()) {
		t.Fatalf("limit was not atomic: %+v %v", r, err)
	}
	for _, in := range r.Results {
		if in.Accepted || in.Code != CodeLimit || in.Changed {
			t.Fatalf("input survived limit: %+v", in)
		}
	}
}

func TestBatchLimit(t *testing.T) {
	s, _, _, genesis := newGenesis(t)
	envs := make([][]byte, MaxBatch+1)
	for i := range envs {
		envs[i] = genesis
	}
	expectLimit(t, s, envs...)
}

func TestEverOwnerLimit(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	envs := make([][]byte, 0, MaxOwners-1)
	parent := a
	for i := 1; i < MaxOwners; i++ {
		next := device(fmt.Sprintf("node-%d", i))
		envs = append(envs, signed(t, parent, network, payload(addKind, uint64(i+1), next)))
		parent = next
	}
	applyOK(t, s, testNow, envs...)
	if len(s.graph.ever) != MaxOwners {
		t.Fatal("owner boundary")
	}
	expectLimit(t, s, signed(t, a, network, payload(addKind, 100, device("node-extra"))))
	applyOK(t, s, testNow, signed(t, a, network, payload(removeKind, 101, device("node-1"))))
	if len(s.graph.ever) != MaxOwners || len(s.Owners()) != 1 {
		t.Fatal("removal freed ever-owner capacity or kept descendant owners active")
	}
	expectLimit(t, s, signed(t, a, network, payload(addKind, 102, device("node-extra"))))
}

func TestRetainedLimit(t *testing.T) {
	s, keys, network, _ := fullRoster(t)
	extra := signed(t, keys[31], network, payload(memberKind, 10000, device("phone-32")))
	expectLimit(t, s, extra)
}

func TestCurrentMemberLimit(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	envs := make([][]byte, 0, MaxMembers)
	for i := range MaxMembers {
		envs = append(envs, signed(t, a, network, payload(memberKind, uint64(i+2), device(fmt.Sprintf("phone-%d", i)))))
	}
	applyOK(t, s, testNow, envs...)
	if len(s.Members(testNow)) != MaxMembers {
		t.Fatal("member boundary")
	}
	expectLimit(t, s, signed(t, a, network, payload(memberKind, 1000, device("phone-extra"))))
}

func TestRevocationLimit(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	for batch := 0; batch < 2; batch++ {
		envs := make([][]byte, 0, MaxBatch)
		for j := range MaxBatch / 2 {
			i := batch*(MaxBatch/2) + j
			phone := device(fmt.Sprintf("phone-%d", i))
			envs = append(envs, signed(t, a, network, payload(memberKind, uint64(i*2+2), phone)), signed(t, a, network, payload(revokeKind, uint64(i*2+3), phone)))
		}
		applyOK(t, s, testNow, envs...)
	}
	if countRevokes(s.records) != MaxRevokes {
		t.Fatal("revoke boundary")
	}
	extra := device("phone-extra")
	expectLimit(t, s, signed(t, a, network, payload(memberKind, 2000, extra)), signed(t, a, network, payload(revokeKind, 2001, extra)))
}

func TestUnreferencedRevocationLimit(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	envs := make([][]byte, 0, MaxRevokes)
	for i := range MaxRevokes {
		envs = append(envs, signed(t, a, network, payload(revokeKind, uint64(i+2), device(fmt.Sprintf("phone-%d", i)))))
	}
	applyOK(t, s, testNow, envs...)
	if countRevokes(s.records) != MaxRevokes || len(s.Members(testNow)) != 0 {
		t.Fatal("unreferenced revoke boundary")
	}
	expectLimit(t, s, signed(t, a, network, payload(revokeKind, 1000, device("phone-extra"))))
}

func TestMemberLifetimeLimit(t *testing.T) {
	for _, delta := range []uint64{0, 1} {
		t.Run(fmt.Sprintf("limit-plus-%d", delta), func(t *testing.T) {
			s, a, network, _ := newGenesis(t)
			phone := device("phone-1")
			p := payload(memberKind, 1, phone)
			p.ExpiresMs = p.Seq + uint64(MaxMemberLifetime.Milliseconds()) + delta
			want := Code("")
			if delta != 0 {
				want = CodeRange
			}
			if _, err := scan(encoded(p), Version); codeOf(err) != want {
				t.Fatalf("scan: %v", err)
			}
			if _, err := Sign(a.priv, network, p); codeOf(err) != want {
				t.Fatalf("sign: %v", err)
			}
			before := s.Records()
			r, err := s.Apply([][]byte{signPayload(Version, a.priv, network, encoded(p))}, testNow)
			if err != nil || r.Results[0].Code != want || r.Results[0].Accepted != (delta == 0) {
				t.Fatalf("apply: %+v %v", r, err)
			}
			if delta != 0 && (!reflect.DeepEqual(before, s.Records()) || r.Changed) {
				t.Fatal("invalid lifetime changed state")
			}
			if _, _, ok := s.Admit(phone.noise, testNow); ok != (delta == 0) {
				t.Fatal("lifetime admission")
			}
		})
	}
	p := payload(memberKind, 1, device("phone-1"))
	p.Seq, p.ExpiresMs = MaxInteger-1, MaxInteger
	if _, err := scan(encoded(p), Version); err != nil {
		t.Fatalf("maximum integer: %v", err)
	}
}

// A full roster of envelopes at their largest is exactly MaxRosterSize.
func TestRosterSizeIsRecordsTimesEnvelope(t *testing.T) {
	if MaxRecords*MaxEnvelopeSize != MaxRosterSize || MaxPayloadSize != MaxEnvelopeSize-EnvelopeHeaderSize {
		t.Fatalf("%d records of %d bytes is not %d", MaxRecords, MaxEnvelopeSize, MaxRosterSize)
	}
}
