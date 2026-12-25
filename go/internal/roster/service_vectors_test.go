package roster

import (
	"testing"
	"time"

	"github.com/Bowl42/keywire/go/internal/wirepb"
)

// serviceMergeVectors are the merges that service records take part in, in
// the form of the merge vectors.
func serviceMergeVectors(t *testing.T) mergeFile {
	a, b := device("node-a"), device("node-b")
	files, rekeyed, chat, phone := device("files-1"), device("files-1"), device("chat-1"), device("phone-1")
	rekeyed.name, rekeyed.noise = "files-1-rekeyed", device("files-2").noise
	network := NetworkID(a.pub)
	keys := []identity{a, b, files, rekeyed, chat, phone}
	queries := make([][32]byte, 0, len(keys))
	for _, k := range keys {
		queries = append(queries, k.noise)
	}
	f := mergeFile{NetworkID: hx(network[:]), Keys: namedKeys(keys...)}
	env := func(signer identity, kind wirepb.RecordKind, seq uint64, subject identity) []byte {
		return signed(t, signer, network, payload(kind, seq, subject))
	}
	changed := func(signer identity, kind wirepb.RecordKind, seq uint64, subject identity, change func(*wirepb.RecordPayload)) []byte {
		p := payload(kind, seq, subject)
		change(p)
		return signed(t, signer, network, p)
	}
	genesis, ab := env(a, addKind, 1, a), env(a, addKind, 2, b)
	filesA, filesNode := env(a, serviceKind, 10, files), env(files, nodeKind, 11, files)
	var s *State
	var scenario *mergeScenario
	start := func(name string) {
		f.Scenarios = append(f.Scenarios, mergeScenario{Name: name})
		scenario = &f.Scenarios[len(f.Scenarios)-1]
		s = New(network)
	}
	step := func(now time.Time, envs ...[]byte) {
		r, err := s.Apply(envs, now)
		st := mergeStep{Now: now.UnixMilli(), Apply: []string{}, Expect: snapshot(s, r, err, now, queries)}
		for _, b := range envs {
			st.Apply = append(st.Apply, hx(b))
		}
		scenario.Steps = append(scenario.Steps, st)
	}
	start("service-with-its-node-record")
	step(testNow, genesis, filesA)
	step(testNow, filesNode)
	start("node-record-before-its-service")
	step(testNow, genesis, filesNode)
	step(testNow, filesNode, filesA)
	start("service-signs-only-its-node-record")
	step(testNow, genesis, filesA)
	step(testNow, env(files, memberKind, 20, phone), env(files, revokeKind, 21, a), env(files, addKind, 22, b), env(files, removeKind, 23, b),
		env(files, networkKind, 24, files), env(files, serviceKind, 25, files), env(files, serviceKind, 26, chat))
	start("service-expires-with-grace-then-dropped")
	step(testNow, genesis, filesA, filesNode)
	expires := testNow.Add(time.Hour)
	step(expires.Add(MemberGrace - time.Millisecond))
	step(expires.Add(MemberGrace))
	step(expires.Add(MemberRetention))
	step(expires.Add(MemberRetention + time.Millisecond))
	step(expires.Add(MemberRetention+time.Millisecond), filesA, filesNode)
	start("latest-seq-wins-over-expiry")
	step(testNow, genesis, changed(a, serviceKind, 10, files, func(p *wirepb.RecordPayload) { p.ExpiresMs += 3600000 }), env(a, serviceKind, 11, rekeyed))
	start("rekeyed-by-another-owner")
	step(testNow, genesis, ab, filesA, env(b, serviceKind, 12, rekeyed))
	step(testNow, env(a, revokeKind, 13, rekeyed))
	start("revoked-service-frees-its-node-id")
	step(testNow, genesis, filesA, env(a, revokeKind, 12, files))
	step(testNow, changed(a, serviceKind, 13, chat, func(p *wirepb.RecordPayload) { p.NodeId = files.node[:] }))
	start("owner-keeps-its-node-id")
	step(testNow, genesis, changed(a, serviceKind, 10, files, func(p *wirepb.RecordPayload) { p.NodeId = a.node[:] }))
	start("services-share-a-node-id")
	step(testNow, genesis, filesA, changed(a, serviceKind, 12, chat, func(p *wirepb.RecordPayload) { p.NodeId = files.node[:] }))
	start("services-share-a-noise-key")
	step(testNow, genesis, filesA, changed(a, serviceKind, 12, chat, func(p *wirepb.RecordPayload) { p.SubjectNoiseKey = files.noise[:] }))
	start("one-role-for-a-noise-key")
	step(testNow, genesis, ab, env(a, memberKind, 9, files), filesA, changed(a, serviceKind, 12, chat, func(p *wirepb.RecordPayload) { p.SubjectNoiseKey = b.noise[:] }))
	start("ever-owner-is-no-service")
	step(testNow, genesis, ab, changed(a, serviceKind, 12, b, func(p *wirepb.RecordPayload) { p.SubjectNoiseKey = chat.noise[:] }))
	step(testNow, env(a, removeKind, 13, b))
	start("owner-remove-drops-its-services")
	step(testNow, genesis, ab, env(b, serviceKind, 10, files), filesNode, env(b, memberKind, 12, phone))
	step(testNow, env(a, removeKind, 13, b))
	start("owner-remove-carries-services-over")
	// b's record of the service outranks a's older one of its former Noise
	// key; what a signs in b's place must outrank that too.
	step(testNow, genesis, ab, env(a, serviceKind, 5000, files), env(b, serviceKind, 6000, rekeyed), filesNode)
	grants, err := s.RemovalGrants(a.pub, b.pub, testNow)
	if err != nil {
		t.Fatal(err)
	}
	carried, _, err := SignGrants(a.priv, network, append(grants, payload(removeKind, 0, b)), 0, testNow)
	if err != nil {
		t.Fatal(err)
	}
	step(testNow, carried...)
	start("member-of-an-application")
	step(testNow, genesis, changed(a, memberKind, 10, phone, func(p *wirepb.RecordPayload) { p.App = "example.chat" }))
	return f
}
