package roster

import (
	"bytes"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/wirepb"
)

func admits(s *State, k identity, now time.Time) Role {
	role, _, _ := s.Admit(k.noise, now)
	return role
}

func TestServiceIsNoOwner(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	files := device("files-1")
	applyOK(t, s, testNow, signed(t, a, network, payload(serviceKind, 2, files)), signed(t, files, network, payload(nodeKind, 3, files)))
	if admits(s, files, testNow) != RoleService {
		t.Fatal("the service is not admitted as one")
	}
	owners := s.Owners()
	if len(owners) != 1 || owners[0].SigningKey != a.pub {
		t.Fatalf("owners are %+v", owners)
	}
	if len(s.Members(testNow)) != 0 {
		t.Fatal("the service is listed as a member")
	}
	if _, _, ok := s.OwnerRank(files.noise); ok {
		t.Fatal("the service has an owner's rank")
	}
	if app := s.App(files.noise, testNow); app != "example.files" {
		t.Fatalf("the service's application is %q", app)
	}
	services := s.Services(testNow)
	if len(services) != 1 || len(services[0].Endpoints) != 1 {
		t.Fatalf("services are %+v", services)
	}
	services[0].Endpoints[0] = "changed"
	if s.Services(testNow)[0].Endpoints[0] == "changed" {
		t.Fatal("Services returned the state's own slice")
	}
}

// TestNoRecordOutlivesARevoke holds the bound a revoked key rests on: a
// revoke is dropped only once no record signed before it can still count.
func TestNoRecordOutlivesARevoke(t *testing.T) {
	for _, life := range []time.Duration{MaxMemberLifetime, MaxServiceLifetime} {
		if life+MemberRetention >= RevokeRetention {
			t.Fatalf("a record of %v is kept as long as the revoke of its key", life)
		}
	}
}

func TestRestoreWithLapsedService(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	files := device("files-1")
	applyOK(t, s, testNow, signed(t, a, network, payload(serviceKind, 2, files)), signed(t, files, network, payload(nodeKind, 3, files)))
	stored := s.Records()
	later := serviceEnd(2).Add(time.Millisecond)
	restored, _, err := Restore(network, stored, later)
	if err != nil {
		t.Fatalf("a stored roster with a lapsed service does not load: %v", err)
	}
	if len(restored.records) != 1 {
		t.Fatalf("%d records are left", len(restored.records))
	}
	// A node record of a signer that no record made a service is refused.
	stored = append(stored[:0:0], stored...)
	stored = append(stored, signed(t, device("stranger"), network, payload(nodeKind, 3, device("stranger"))))
	if _, _, err := Restore(network, stored, testNow); codeOf(err) != CodeNotOwner {
		t.Fatalf("a stranger's node record: %v", err)
	}
}

// TestRemovalKeepsServices removes an owner from random rosters of few keys,
// so that services share Noise keys and NodeIDs, are rekeyed, revoked and
// lapse, some signed ahead of the clock: the removal changes no service that
// is admitted, then or later, whatever records come back.
func TestRemovalKeepsServices(t *testing.T) {
	_, a, network, genesis := newGenesis(t)
	b, c := device("node-b"), device("node-c")
	signers := []identity{a, b, c}
	var keys []identity
	for _, name := range []string{"files-1", "files-2", "files-3", "files-4", "files-5"} {
		keys = append(keys, device(name))
	}
	now := testNow.Add(5 * time.Second)
	random := rand.New(rand.NewPCG(3, 4))
	carried := 0
	for range 400 {
		// The third owner falls with the removed one, or stays.
		envs := [][]byte{genesis, signed(t, a, network, payload(addKind, 1, b)), signed(t, signers[random.IntN(2)], network, payload(addKind, 2, c))}
		for range 2 + random.IntN(8) {
			p := payload(serviceKind, 100+random.Uint64N(10_000), keys[random.IntN(3)])
			noise, node := keys[random.IntN(len(keys))], keys[random.IntN(len(keys))]
			p.SubjectNoiseKey, p.NodeId = noise.noise[:], node.node[:]
			days := []uint64{0, 1, 7, 45}[random.IntN(4)]
			p.ExpiresMs = p.Seq + days*uint64((24*time.Hour).Milliseconds())
			envs = append(envs, signed(t, signers[random.IntN(3)], network, p))
		}
		if random.IntN(2) == 0 {
			envs = append(envs, signed(t, a, network, payload(revokeKind, 50, keys[random.IntN(len(keys))])))
		}
		before := New(network)
		applyOK(t, before, now, envs...)
		after := before.Clone()
		records := removal(t, after, a, b, now)
		carried += len(records) - 2
		applyOK(t, after, now, records...)
		for _, days := range []int{0, 1, 2, 7, 8, 14, 15, 44, 45, 46, 51, 52, 53, 60} {
			at := now.Add(time.Duration(days) * 24 * time.Hour)
			if _, err := after.Apply(envs, at); err != nil {
				t.Fatal(err)
			}
			for _, k := range keys {
				was, is := before.admitted[k.noise], after.admitted[k.noise]
				wasOK, isOK := fresh(was.expires, at, MemberGrace) && was.record != nil, fresh(is.expires, at, MemberGrace) && is.record != nil
				if wasOK != isOK || wasOK && !bytes.Equal(was.record.p.SubjectSigningKey, is.record.p.SubjectSigningKey) {
					t.Fatalf("after %d days %s is admitted: %v, before the removal %v", days, k.name, isOK, wasOK)
				}
			}
		}
	}
	if carried == 0 {
		t.Fatal("no service was carried over")
	}
}

// TestServiceMergeOrder merges the same records in many orders: whatever
// the order and the batches, once each was offered again the states agree.
func TestServiceMergeOrder(t *testing.T) {
	_, a, network, genesis := newGenesis(t)
	b, files, chat, phone := device("node-b"), device("files-1"), device("chat-1"), device("phone-1")
	rekeyed := files
	rekeyed.noise = device("files-2").noise
	envs := [][]byte{
		genesis,
		signed(t, a, network, payload(addKind, 2, b)),
		signed(t, a, network, payload(serviceKind, 3, files)),
		signed(t, b, network, payload(serviceKind, 4, rekeyed)),
		signed(t, files, network, payload(nodeKind, 5, files)),
		signed(t, files, network, payload(nodeKind, 6, rekeyed)),
		signed(t, b, network, payload(serviceKind, 7, chat)),
		signed(t, chat, network, payload(nodeKind, 8, chat)),
		signed(t, a, network, payload(memberKind, 9, phone)),
		signed(t, a, network, payload(serviceKind, 10, phone)),
		signed(t, b, network, payload(revokeKind, 11, chat)),
		signed(t, a, network, payload(removeKind, 12, b)),
	}
	random := rand.New(rand.NewPCG(1, 2))
	var want [][]byte
	for range 200 {
		random.Shuffle(len(envs), func(i, j int) { envs[i], envs[j] = envs[j], envs[i] })
		s := New(network)
		for range len(envs) {
			for start := 0; start < len(envs); {
				n := 1 + random.IntN(len(envs)-start)
				if _, err := s.Apply(envs[start:start+n], testNow); err != nil {
					t.Fatal(err)
				}
				start += n
			}
		}
		if want == nil {
			want = s.Records()
		}
		if !reflect.DeepEqual(s.Records(), want) {
			t.Fatal("the order of records changed the state they leave")
		}
	}
}

func TestServiceDigests(t *testing.T) {
	s, a, network, genesis := newGenesis(t)
	other := New(network)
	applyOK(t, other, testNow, genesis)
	files, chat := device("files-1"), device("chat-1")
	applyOK(t, s, testNow, signed(t, a, network, payload(serviceKind, 2, files)), signed(t, a, network, payload(serviceKind, 3, chat)),
		signed(t, files, network, payload(nodeKind, 4, files)), signed(t, chat, network, payload(nodeKind, 5, chat)))
	if d := s.Digests(); len(d) != 1 || d[0].Signer != a.pub {
		t.Fatalf("services are listed among the signers: %+v", d)
	}
	applyOK(t, other, testNow, s.SignerRecords(a.pub)...)
	missing := s.ServiceRecords(other.ServiceDigests())
	if len(missing) != 2 {
		t.Fatalf("%d records differ, want 2", len(missing))
	}
	applyOK(t, other, testNow, missing...)
	if other.ServiceDigests() != s.ServiceDigests() || len(s.ServiceRecords(other.ServiceDigests())) != 0 {
		t.Fatal("equal rosters have differing digests")
	}
	if s.SignerSeq(files.pub) != testSeq(4) || s.SignerSeq(device("stranger").pub) != 0 {
		t.Fatal("wrong highest seq of a signer")
	}
}

func TestServiceStatement(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	files := device("files-1")
	applyOK(t, s, testNow, signed(t, a, network, payload(serviceKind, 2, files)))
	who, err := s.StatementSigner(files.pub, testNow)
	if err != nil || who.Role != RoleService || who.Node != files.node || who.App != "example.files" {
		t.Fatalf("the service's key stands for %+v, %v", who, err)
	}
	st, err := SignStatement(files.priv, network, "example", []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	proof := s.SignerProof(files.pub, testNow)
	if who, err = VerifyStatementProof(network, st, "example", proof, testNow); err != nil || who.Role != RoleService {
		t.Fatalf("a proof gives %+v, %v", who, err)
	}
	if _, err = s.StatementSigner(files.pub, testNow.Add(time.Hour)); codeOf(err) != CodeNotSigner {
		t.Fatalf("a service signs past its expiry: %v", err)
	}
	// A member with the service's signing key makes it no one's.
	phone := payload(memberKind, 3, device("phone-1"))
	phone.SubjectSigningKey = files.pub[:]
	applyOK(t, s, testNow, signed(t, a, network, phone))
	if _, err = s.StatementSigner(files.pub, testNow); codeOf(err) != CodeConflict {
		t.Fatalf("a shared signing key: %v", err)
	}
}

func TestServiceLimit(t *testing.T) {
	s, a, network, _ := newGenesis(t)
	fill := func(kind wirepb.RecordKind, from, to int) [][]byte {
		envs := make([][]byte, 0, to-from)
		for i := from; i < to; i++ {
			k := device("files-" + strings.Repeat("i", i%32) + string(rune('a'+i/32%26)) + string(rune('a'+i/32/26)))
			envs = append(envs, signed(t, a, network, payload(kind, uint64(i+10), k)))
		}
		return envs
	}
	applyOK(t, s, testNow, fill(serviceKind, 0, MaxServices)...)
	if n := len(s.Services(testNow)); n != MaxServices {
		t.Fatalf("%d services", n)
	}
	expectLimit(t, s, fill(serviceKind, MaxServices, MaxServices+1)...)
	applyOK(t, s, testNow, fill(memberKind, MaxServices, MaxServices+1)...)
}

// TestFullestNodeWithRelayIDs is why a Node may have to leave something
// out: each field may be at its bound, but not all of them at once.
func TestFullestNodeWithRelayIDs(t *testing.T) {
	_, a, network, _ := newGenesis(t)
	p := payload(nodeKind, 1, a)
	p.Seq = MaxInteger
	p.Name = strings.Repeat("a", MaxNameSize)
	p.Endpoints = nil
	long := func(c string) string {
		return "wss://" + strings.Repeat(c, 63) + "." + strings.Repeat("b", MaxEndpointSize-6-64)
	}
	for _, c := range []string{"a", "c", "d", "e", "h", "i"} {
		p.Endpoints = append(p.Endpoints, long(c))
	}
	p.Relays = []string{long("f"), long("g")}
	p.Meta = bytes.Repeat([]byte{0xa5}, MaxMeta-13)
	p.RelayIds = [][]byte{bytes.Repeat([]byte{1}, RelayIDSize), bytes.Repeat([]byte{2}, RelayIDSize)}
	if env := signed(t, a, network, p); len(env) != MaxEnvelopeSize {
		t.Fatalf("the record is %d bytes", len(env))
	}
	p.Meta = append(p.Meta, 0)
	if _, err := Sign(a.priv, network, p); codeOf(err) != CodeSize {
		t.Fatalf("a record above the bound: %v", err)
	}
}
