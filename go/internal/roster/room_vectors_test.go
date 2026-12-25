package roster

import (
	"fmt"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/wirepb"
)

// roomFile is one roster with room for one member and one service more, and
// what may still be merged into it: each case into the roster as it is, not
// after the case before.
type roomFile struct {
	NetworkID string     `json:"network_id"`
	Now       int64      `json:"now"`
	Roster    []string   `json:"roster"`
	Cases     []roomCase `json:"cases"`
}

type roomCase struct {
	Name  string   `json:"name"`
	Apply []string `json:"apply"`
	// Error is limit, or empty if every input is accepted.
	Error string `json:"error"`
}

func roomVectors(t *testing.T) roomFile {
	a, b, c, removed, inactive := device("node-a"), device("node-b"), device("node-c"), device("node-d"), device("node-e")
	network := NetworkID(a.pub)
	key := func(name string, i int) identity { return device(fmt.Sprintf("%s-%d", name, i)) }
	grant := func(signer identity, kind wirepb.RecordKind, subject identity, change func(*wirepb.RecordPayload)) []byte {
		p := payload(kind, 20, subject)
		if change != nil {
			change(p)
		}
		return signed(t, signer, network, p)
	}
	lapsed := func(p *wirepb.RecordPayload) { p.ExpiresMs = 1 }
	noise := func(of identity) func(*wirepb.RecordPayload) {
		return func(p *wirepb.RecordPayload) { p.SubjectNoiseKey = of.noise[:] }
	}
	node := func(of identity) func(*wirepb.RecordPayload) {
		return func(p *wirepb.RecordPayload) { p.NodeId = of.node[:] }
	}
	expires := func(at time.Time) func(*wirepb.RecordPayload) {
		return func(p *wirepb.RecordPayload) { p.ExpiresMs = uint64(at.UnixMilli()) }
	}
	f := roomFile{NetworkID: hx(network[:]), Now: testNow.UnixMilli()}
	base := [][]byte{
		signed(t, a, network, payload(addKind, 1, a)), signed(t, a, network, payload(addKind, 2, b)),
		signed(t, a, network, payload(addKind, 3, c)), signed(t, a, network, payload(addKind, 4, removed)),
		signed(t, removed, network, payload(addKind, 5, inactive)), signed(t, a, network, payload(removeKind, 6, removed)),
	}
	for i := range MaxServices - 1 {
		base = append(base, grant(b, serviceKind, key("files", i), nil))
	}
	for i := range MaxMembers - 1 {
		base = append(base, grant(b, memberKind, key("phone", i), nil))
	}
	for _, env := range base {
		f.Roster = append(f.Roster, hx(env))
	}
	add := func(name, code string, envs ...[]byte) {
		v := roomCase{Name: name, Error: code}
		for _, env := range envs {
			v.Apply = append(v.Apply, hx(env))
		}
		f.Cases = append(f.Cases, v)
	}
	more := map[wirepb.RecordKind][]byte{
		serviceKind: grant(b, serviceKind, key("files", MaxServices), nil),
		memberKind:  grant(b, memberKind, key("phone", MaxMembers), nil),
	}
	// takes is what takes the room left for kind, and free what takes none.
	takes := func(kind wirepb.RecordKind, name string, envs ...[]byte) {
		add(name, "", envs...)
		add(name+"-and-one-more", "limit", append(envs, more[kind])...)
	}
	free := func(kind wirepb.RecordKind, name string, envs ...[]byte) {
		add(name+"-and-one-more", "", append(envs, more[kind])...)
	}
	files, old, phone := device("files-a"), device("files-b"), device("phone-a")
	past := testNow.Add(-MemberGrace)

	takes(serviceKind, "service", grant(b, serviceKind, files, nil))
	takes(serviceKind, "service-of-two-owners", grant(b, serviceKind, files, nil), grant(c, serviceKind, files, nil))
	takes(serviceKind, "service-in-grace", grant(b, serviceKind, files, expires(past.Add(time.Millisecond))))
	takes(serviceKind, "service-with-the-node-id-of-a-lapsed-one", grant(b, serviceKind, old, lapsed), grant(b, serviceKind, files, node(old)))
	takes(serviceKind, "service-with-the-node-id-of-another", grant(b, serviceKind, files, node(key("files", 0))))
	takes(serviceKind, "service-with-the-node-id-of-an-owner", grant(b, serviceKind, files, node(b)))
	takes(serviceKind, "service-with-the-node-id-of-the-genesis-owner", grant(b, serviceKind, files, node(a)))
	takes(serviceKind, "service-below-a-lapsed-record", grant(c, serviceKind, files, nil),
		grant(b, serviceKind, files, func(p *wirepb.RecordPayload) { p.Seq, p.ExpiresMs = p.Seq+1, 1 }))
	takes(serviceKind, "service-with-the-noise-key-of-another", grant(b, serviceKind, files, noise(key("files", 0))))
	takes(serviceKind, "service-with-the-noise-key-of-an-owner", grant(b, serviceKind, files, noise(c)))
	takes(serviceKind, "service-with-the-noise-key-of-a-removed-owner", grant(b, serviceKind, files, noise(removed)))
	free(serviceKind, "service-past-grace", grant(b, serviceKind, files, expires(past)))
	free(serviceKind, "revoked-service", grant(b, serviceKind, files, nil), signed(t, c, network, payload(revokeKind, 30, files)))
	free(serviceKind, "service-with-the-key-of-an-owner", grant(b, serviceKind, c, noise(files)))
	free(serviceKind, "service-with-the-key-of-a-removed-owner", grant(b, serviceKind, removed, noise(files)))
	free(serviceKind, "service-signed-without-standing", grant(inactive, serviceKind, files, nil))
	free(serviceKind, "member-beside-services", grant(b, memberKind, phone, nil))

	takes(memberKind, "member", grant(b, memberKind, phone, nil))
	takes(memberKind, "member-of-two-owners", grant(b, memberKind, phone, nil), grant(c, memberKind, phone, nil))
	takes(memberKind, "member-in-grace", grant(b, memberKind, phone, expires(past.Add(time.Millisecond))))
	takes(memberKind, "member-with-the-noise-key-of-a-lapsed-service", grant(b, serviceKind, phone, lapsed), grant(b, memberKind, phone, nil))
	takes(memberKind, "member-with-the-noise-key-of-a-service", grant(b, memberKind, key("files", 0), nil))
	takes(memberKind, "member-with-the-noise-key-of-an-owner", grant(b, memberKind, c, nil))
	takes(memberKind, "member-with-the-noise-key-of-a-removed-owner", grant(b, memberKind, removed, nil))
	free(memberKind, "member-past-grace", grant(b, memberKind, phone, expires(past)))
	free(memberKind, "revoked-member", grant(b, memberKind, phone, nil), signed(t, c, network, payload(revokeKind, 30, phone)))
	free(memberKind, "member-signed-without-standing", grant(inactive, memberKind, phone, nil))
	return f
}

func testRoomVectors(t *testing.T) {
	var f roomFile
	readVector(t, "room", &f)
	if len(f.Cases) < 40 {
		t.Fatalf("%d cases", len(f.Cases))
	}
	network, now := [32]byte(unhex(t, f.NetworkID)), time.UnixMilli(f.Now)
	envelopes := func(from []string) [][]byte {
		envs := make([][]byte, len(from))
		for i, env := range from {
			envs[i] = unhex(t, env)
		}
		return envs
	}
	base := New(network)
	if _, err := base.ApplyWhole(envelopes(f.Roster), now); err != nil {
		t.Fatal(err)
	}
	if len(base.Services(now)) != MaxServices-1 || len(base.Members(now)) != MaxMembers-1 {
		t.Fatalf("%d services and %d members", len(base.Services(now)), len(base.Members(now)))
	}
	names := make(map[string]bool, len(f.Cases))
	for _, c := range f.Cases {
		if names[c.Name] {
			t.Errorf("two cases are named %q", c.Name)
		}
		names[c.Name] = true
		t.Run(c.Name, func(t *testing.T) {
			s := base.Clone()
			result, err := s.Apply(envelopes(c.Apply), now)
			equalVector(t, string(codeOf(err)), c.Error)
			for _, in := range result.Results {
				equalVector(t, in, InputResult{Accepted: c.Error == "", Code: Code(c.Error), Changed: c.Error == ""})
			}
		})
	}
}
