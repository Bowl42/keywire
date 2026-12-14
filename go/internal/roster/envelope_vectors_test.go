package roster

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Bowl42/keywire/go/internal/wirepb"
)

type payloadVector struct {
	Kind      int32    `json:"kind"`
	Seq       uint64   `json:"seq"`
	Noise     string   `json:"subject_noise_key,omitempty"`
	Signing   string   `json:"subject_signing_key,omitempty"`
	Expires   uint64   `json:"expires_ms,omitempty"`
	Name      string   `json:"name,omitempty"`
	Endpoints []string `json:"endpoints,omitempty"`
	NodeID    string   `json:"node_id,omitempty"`
	Relays    []string `json:"relays,omitempty"`
	Meta      string   `json:"meta,omitempty"`
	Temporary bool     `json:"temporary,omitempty"`
}

type envelopeExpect struct {
	OK       bool           `json:"ok"`
	Code     Code           `json:"code,omitempty"`
	RecordID string         `json:"record_id,omitempty"`
	Signer   string         `json:"signer,omitempty"`
	Payload  *payloadVector `json:"payload,omitempty"`
}

type envelopeCase struct {
	Name     string         `json:"name"`
	Envelope string         `json:"envelope"`
	Expect   envelopeExpect `json:"expect"`
}

type envelopeFile struct {
	NetworkID string         `json:"network_id"`
	Now       int64          `json:"now"`
	Keys      []vectorKey    `json:"keys"`
	Cases     []envelopeCase `json:"cases"`
}

func decodedVector(p *wirepb.RecordPayload) *payloadVector {
	return &payloadVector{int32(p.Kind), p.Seq, hx(p.SubjectNoiseKey), hx(p.SubjectSigningKey), p.ExpiresMs, p.Name, p.Endpoints, hx(p.NodeId), p.Relays, hx(p.Meta), p.Temporary}
}

func envelopeVectors(t *testing.T) envelopeFile {
	a, b, phone := device("node-a"), device("node-b"), device("phone-1")
	network := NetworkID(a.pub)
	f := envelopeFile{NetworkID: hx(network[:]), Now: testNow.UnixMilli(), Keys: namedKeys(a, b, phone)}
	add := func(name string, env []byte, code Code) {
		e := envelopeExpect{OK: code == "", Code: code}
		if code == "" {
			r, err := parse(env, network)
			if err != nil {
				t.Fatal(err)
			}
			e.RecordID, e.Signer, e.Payload = hx(r.id[:]), hx(r.signer[:]), decodedVector(r.p)
		}
		f.Cases = append(f.Cases, envelopeCase{name, hx(env), e})
	}
	raw := func(name string, p []byte, code Code) { add(name, signPayload(Version, a.priv, network, p), code) }
	valid := func(p *wirepb.RecordPayload) []byte { return signed(t, a, network, p) }
	for _, kind := range []wirepb.RecordKind{memberKind, revokeKind, addKind, removeKind, nodeKind, networkKind} {
		subject := phone
		if kind == addKind {
			subject = a
		}
		if kind == removeKind {
			subject = b
		}
		if kind == nodeKind {
			subject = a
		}
		add(fmt.Sprintf("valid-%s", strings.ToLower(strings.TrimPrefix(kind.String(), "RECORD_KIND_"))), valid(payload(kind, 1, subject)), "")
	}
	boundary := payload(nodeKind, 1, a)
	boundary.Seq = MaxInteger
	boundary.Name = strings.Repeat("a", MaxNameSize)
	// The longest URLs, their first label of 63 bytes.
	longest := func(label string) string {
		return "wss://" + strings.Repeat(label, 63) + "." + strings.Repeat("b", MaxEndpointSize-6-64)
	}
	boundary.Endpoints = []string{longest("a"), longest("c"), longest("d"), longest("e"), longest("h"), longest("i")}
	boundary.Relays = []string{longest("f"), longest("g")}
	boundary.Meta = bytes.Repeat([]byte{0xa5}, MaxMeta)
	// Every field at its limit still fits one envelope.
	fullest := valid(boundary)
	if len(fullest) > MaxEnvelopeSize {
		t.Fatalf("the fullest node record is %d bytes", len(fullest))
	}
	t.Logf("the fullest node record is %d bytes", len(fullest))
	add("valid-node-at-field-limits", fullest, "")
	boundary = payload(nodeKind, 1, a)
	boundary.Endpoints = nil
	add("valid-node-without-endpoints", valid(boundary), "")
	boundary = payload(nodeKind, 1, a)
	boundary.Relays = []string{"ws://a", longest("a")}
	add("valid-node-with-relays", valid(boundary), "")
	boundary.Relays = append(boundary.Relays, "ws://b")
	raw("three-relays", encoded(boundary), CodeEndpoint)
	boundary.Relays = []string{"https://relay.example"}
	raw("relay-bad-scheme", encoded(boundary), CodeEndpoint)
	boundary = payload(memberKind, 1, phone)
	boundary.Relays = []string{"ws://a"}
	raw("member-with-relays", encoded(boundary), CodeFieldForbidden)
	boundary = payload(nodeKind, 1, a)
	boundary.Meta = bytes.Repeat([]byte{0xa5}, MaxMeta)
	add("valid-node-with-meta-at-limit", valid(boundary), "")
	boundary.Meta = bytes.Repeat([]byte{0xa5}, MaxMeta+1)
	raw("meta-too-long", encoded(boundary), CodeMeta)
	boundary = payload(memberKind, 1, phone)
	boundary.Meta = []byte{0x00, 0x01, 0xff}
	add("valid-member-with-meta", valid(boundary), "")
	boundary = payload(revokeKind, 1, phone)
	boundary.Meta = []byte{0x01}
	raw("revoke-with-meta", encoded(boundary), CodeFieldForbidden)
	boundary = payload(networkKind, 1, a)
	boundary.Meta = []byte{0x01}
	raw("network-with-meta", encoded(boundary), CodeFieldForbidden)
	boundary = payload(memberKind, 1, phone)
	boundary.Meta, boundary.Temporary = []byte{0x02}, true
	add("valid-temporary-member", valid(boundary), "")
	raw("temporary-not-one", append(encoded(boundary)[:len(encoded(boundary))-1], 2), CodeRange)
	boundary = payload(revokeKind, 1, phone)
	boundary.Temporary = true
	raw("revoke-temporary", encoded(boundary), CodeFieldForbidden)
	boundary = payload(memberKind, 1, phone)
	boundary.Name = "phone-\u03b1"
	add("valid-UTF8-name", valid(boundary), "")
	boundary = payload(memberKind, 1, phone)
	boundary.ExpiresMs = boundary.Seq + uint64(MaxMemberLifetime.Milliseconds())
	add("valid-member-at-lifetime-limit", valid(boundary), "")
	boundary.ExpiresMs++
	raw("member-exceeds-lifetime-limit", encoded(boundary), CodeRange)
	base := valid(payload(memberKind, 1, phone))
	add("too-short", base[:97], CodeSize)
	add("too-long", make([]byte, MaxEnvelopeSize+1), CodeSize)
	add("empty-payload", base[:97], CodeSize)
	add(fmt.Sprintf("payload-%d", MaxPayloadSize+1), signPayload(Version, a.priv, network, make([]byte, MaxPayloadSize+1)), CodeSize)
	raw("minimum-envelope-truncated-field", []byte{8}, CodeTrailing)
	raw("maximum-envelope-unknown-field", make([]byte, MaxPayloadSize), CodeFieldUnknown)
	altered := bytes.Clone(base)
	altered[0] = 3
	add("unknown-version", altered, CodeVersion)
	altered = bytes.Clone(base)
	copy(altered[1:33], fieldPrime[:])
	add("non-canonical-signer", altered, CodeSignerKey)
	for i, k := range smallOrderKeys {
		altered = bytes.Clone(base)
		copy(altered[1:33], k[:])
		add(fmt.Sprintf("small-order-signer-%d", i), altered, CodeSignerKey)
	}
	altered = bytes.Clone(base)
	carry := uint16(0)
	for i, c := range scalarOrder {
		carry += uint16(altered[65+i]) + uint16(c)
		altered[65+i] = byte(carry)
		carry >>= 8
	}
	add("signature-S-plus-L", altered, CodeSignature)
	altered = bytes.Clone(base)
	altered[33] ^= 1
	add("signature-bit-flipped", altered, CodeSignature)
	add("wrong-network", signPayload(Version, a.priv, [32]byte{}, base[97:]), CodeSignature)
	p := encoded(payload(memberKind, 1, phone))
	raw("unknown-field", append(bytes.Clone(p), 0x60, 1), CodeFieldUnknown)
	raw("zero-field", []byte{0, 1}, CodeFieldUnknown)
	raw("reversed-fields", append([]byte{0x10, 1}, p...), CodeFieldOrder)
	raw("endpoint-split-around-name", append(append([]byte{8, 5, 16, 1, 58, 6}, []byte("ws://a")...), 50, 1, 'a', 58, 6), CodeFieldOrder)
	raw("duplicate-kind", append([]byte{8, 1}, p...), CodeFieldDuplicate)
	raw("wrong-wire", []byte{0x0a, 1, 1}, CodeWireType)
	raw("wire-before-duplicate", []byte{8, 1, 0x0a, 1, 1}, CodeWireType)
	raw("non-minimal-tag", append([]byte{0x88, 0}, p[1:]...), CodeVarint)
	raw("non-minimal-value", append([]byte{8, 0x81, 0}, p[2:]...), CodeVarint)
	raw("eleven-byte-value", append([]byte{8}, append(bytes.Repeat([]byte{0x80}, 10), 0)...), CodeVarint)
	raw("eleven-byte-tag", append(bytes.Repeat([]byte{0x80}, 10), 0), CodeVarint)
	raw("non-minimal-length", []byte{8, 1, 16, 1, 26, 0xa0, 0}, CodeVarint)
	raw("explicit-zero-seq", []byte{8, 1, 16, 0}, CodeDefaultEncoded)
	raw("empty-scalar", []byte{8, 5, 16, 1, 50, 0}, CodeDefaultEncoded)
	raw("length-overrun", []byte{8, 1, 16, 1, 26, 32, 1}, CodeTrailing)
	raw("incomplete-field", append(bytes.Clone(p), 0x80), CodeTrailing)
	raw("incomplete-value", []byte{8}, CodeTrailing)
	raw("kind-seven", []byte{8, 7}, CodeKind)
	raw("network-missing-name", []byte{8, 6, 16, 1}, CodeFieldMissing)
	pNetwork := payload(networkKind, 1, a)
	pNetwork.Endpoints = []string{"ws://a"}
	raw("network-forbidden-endpoints", encoded(pNetwork), CodeFieldForbidden)
	add("network-non-owner-signer", signed(t, phone, network, payload(networkKind, 1, phone)), CodeNotOwner)
	raw("missing-fields", []byte{8, 1}, CodeFieldMissing)
	raw("missing-before-forbidden", append([]byte{8, 4, 16, 1, 26, 32}, phone.noise[:]...), CodeFieldMissing)
	pForbidden := payload(nodeKind, 1, a)
	pForbidden.SubjectNoiseKey = phone.noise[:]
	raw("forbidden-noise", encoded(pForbidden), CodeFieldForbidden)
	pNode := payload(addKind, 1, b)
	pNode.NodeId = nil
	raw("owner-add-without-node-id", encoded(pNode), CodeFieldMissing)
	pNode = payload(addKind, 1, b)
	pNode.NodeId = b.node[:NodeIDSize-1]
	raw("node-id-short", encoded(pNode), CodeNodeID)
	pNode = payload(addKind, 1, b)
	pNode.NodeId = append(bytes.Clone(b.node[:]), 1)
	raw("node-id-long", encoded(pNode), CodeNodeID)
	pNode = payload(addKind, 1, b)
	pNode.NodeId = make([]byte, NodeIDSize)
	raw("node-id-zero", encoded(pNode), CodeNodeID)
	pNode = payload(memberKind, 1, phone)
	pNode.NodeId = b.node[:]
	raw("forbidden-node-id", encoded(pNode), CodeFieldForbidden)
	pRange := payload(memberKind, 1, phone)
	pRange.Seq = 1 << 53
	raw("sequence-too-large", encoded(pRange), CodeRange)
	pRange = payload(memberKind, 1, phone)
	pRange.ExpiresMs = 1 << 53
	raw("expiry-too-large", encoded(pRange), CodeRange)
	for _, c := range []struct{ name, value string }{{"name-C0", "phone\x1f"}, {"name-DEL", "phone\x7f"}, {"name-C1", "phone\u0085"}, {"name-too-long", strings.Repeat("a", 65)}, {"name-leading-space", " phone"}, {"name-trailing-space", "phone "}, {"name-bidi-override", "pho\u202ene"}} {
		q := payload(memberKind, 1, phone)
		q.Name = c.value
		raw(c.name, encoded(q), CodeName)
	}
	raw("name-invalid-UTF8", append([]byte{8, 5, 16, 1, 50, 1}, 0xff), CodeName)
	for _, c := range []struct{ name, value string }{{"endpoint-http", "http://node-a.example"}, {"endpoint-space", "ws://node a"}, {"endpoint-five-bytes", "ws://"}, {"endpoint-too-long", longest("a") + "b"}, {"endpoint-non-ASCII", "ws://é"}, {"endpoint-DEL", "ws://a\x7f"}, {"endpoint-uppercase-host", "ws://Node-a.example"}, {"endpoint-query", "ws://node-a.example/?x"}, {"endpoint-label-too-long", "ws://" + strings.Repeat("a", 64)}, {"endpoint-port-0", "ws://node-a.example:0"}} {
		q := payload(nodeKind, 1, a)
		q.Endpoints = []string{c.value}
		raw(c.name, encoded(q), CodeEndpoint)
	}
	q := payload(nodeKind, 1, a)
	q.Endpoints = make([]string, MaxEndpoints+1)
	for i := range q.Endpoints {
		q.Endpoints[i] = fmt.Sprintf("ws://node-%d", i)
	}
	raw("five-endpoints", encoded(q), CodeEndpoint)
	q = payload(nodeKind, 1, a)
	q.Endpoints = []string{"ws://node-a.example", "ws://node-a.example"}
	raw("endpoint-twice", encoded(q), CodeEndpoint)
	q = payload(nodeKind, 1, a)
	q.Relays = []string{"wss://relay.example", "wss://relay.example"}
	raw("relay-twice", encoded(q), CodeEndpoint)
	q = payload(memberKind, 1, phone)
	q.SubjectNoiseKey = phone.noise[:31]
	raw("short-noise-key", encoded(q), CodeKey)
	q = payload(memberKind, 1, phone)
	q.SubjectNoiseKey = make([]byte, 32)
	raw("zero-noise-key", encoded(q), CodeKey)
	q = payload(addKind, 1, b)
	q.SubjectSigningKey = b.pub[:31]
	raw("short-signing-key", encoded(q), CodeKey)
	q = payload(addKind, 1, b)
	q.SubjectSigningKey = smallOrderKeys[0][:]
	raw("small-order-subject", encoded(q), CodeKey)
	q = payload(addKind, 1, b)
	q.SubjectSigningKey = fieldPrime[:]
	raw("non-canonical-subject", encoded(q), CodeKey)
	add("foreign-self-signed-owner", signed(t, b, network, payload(addKind, 1, b)), CodeGenesis)
	add("remove-genesis", valid(payload(removeKind, 1, a)), CodeGenesis)
	q = payload(memberKind, 1, phone)
	q.ExpiresMs = uint64(testNow.Add(-MemberRetention - time.Millisecond).UnixMilli())
	add("expired-member", valid(q), CodeExpired)
	add("non-owner-signer", signed(t, b, network, payload(memberKind, 1, phone)), CodeNotOwner)
	q = payload(memberKind, 1, phone)
	q.SubjectSigningKey = phone.pub[:]
	add("valid-member-with-signing-key", valid(q), "")
	q.SubjectSigningKey = phone.pub[:31]
	raw("member-signing-key-short", encoded(q), CodeKey)
	q.SubjectSigningKey = smallOrderKeys[3][:]
	raw("member-signing-key-small-order", encoded(q), CodeKey)
	q.SubjectSigningKey = fieldPrime[:]
	raw("member-signing-key-non-canonical", encoded(q), CodeKey)
	// The fullest member record: every field at its bound.
	q = payload(memberKind, 1, phone)
	q.Seq, q.ExpiresMs = MaxInteger-uint64(MaxMemberLifetime.Milliseconds()), MaxInteger
	q.SubjectSigningKey = phone.pub[:]
	q.Name = strings.Repeat("m", MaxNameSize)
	q.Meta = bytes.Repeat([]byte{0x5a}, MaxMeta)
	q.Temporary = true
	fullestMember := valid(q)
	if len(fullestMember) != 512 {
		t.Fatalf("the fullest member record is %d bytes", len(fullestMember))
	}
	add("valid-member-at-field-limits", fullestMember, "")

	// Version 2 (genesis-retire) envelope parsing and rejection vectors.
	pin1 := sha256.Sum256([]byte("pin-1"))
	pin2 := sha256.Sum256([]byte("pin-2"))
	if bytes.Compare(pin1[:], pin2[:]) > 0 {
		pin1, pin2 = pin2, pin1
	}
	rawV2 := func(name string, signer identity, p []byte, code Code) {
		add(name, signPayload(Version2, signer.priv, network, p), code)
	}
	retirePayload := &wirepb.RecordPayload{
		Kind:              retireKind,
		Seq:               testSeq(1),
		SubjectSigningKey: a.pub[:],
		AcceptedOwnerAdds: [][]byte{pin1[:], pin2[:]},
	}
	// Valid v2 genesis-retire signed by b (passes all checks 1-11, fails only not_owner since b is not in [genesis]).
	add("genesis-retire-valid-format", signed(t, b, network, retirePayload), CodeNotOwner)
	// Version mismatch: kind 7 in v1 envelope, kind 1 in v2 envelope.
	raw("v1-genesis-retire", encoded(retirePayload), CodeKind)
	rawV2("v2-member", a, encoded(payload(memberKind, 1, phone)), CodeKind)
	// Field 12 unknown in v1.
	raw("v1-accepted-owner-adds", append(encoded(payload(removeKind, 1, b)), 0x62, 32), CodeFieldUnknown)
	// Genesis checks: self-signed or non-genesis subject.
	rawV2("genesis-retire-self-signed", a, encoded(retirePayload), CodeGenesis)
	q = &wirepb.RecordPayload{
		Kind:              retireKind,
		Seq:               testSeq(1),
		SubjectSigningKey: b.pub[:],
		AcceptedOwnerAdds: [][]byte{pin1[:]},
	}
	rawV2("genesis-retire-non-genesis-subject", a, encoded(q), CodeGenesis)
	// accepted_owner_adds canonical rules: missing, short, unsorted, duplicate, over MaxOwners.
	q = &wirepb.RecordPayload{Kind: retireKind, Seq: testSeq(1), SubjectSigningKey: a.pub[:]}
	rawV2("genesis-retire-missing-pinned", b, encoded(q), CodeFieldMissing)
	q = &wirepb.RecordPayload{Kind: retireKind, Seq: testSeq(1), SubjectSigningKey: a.pub[:], AcceptedOwnerAdds: [][]byte{pin1[:31]}}
	rawV2("genesis-retire-short-pinned", b, encoded(q), CodeKey)
	q = &wirepb.RecordPayload{Kind: retireKind, Seq: testSeq(1), SubjectSigningKey: a.pub[:], AcceptedOwnerAdds: [][]byte{pin2[:], pin1[:]}}
	rawV2("genesis-retire-unsorted-pinned", b, encoded(q), CodeKey)
	q = &wirepb.RecordPayload{Kind: retireKind, Seq: testSeq(1), SubjectSigningKey: a.pub[:], AcceptedOwnerAdds: [][]byte{pin1[:], pin1[:]}}
	rawV2("genesis-retire-duplicate-pinned", b, encoded(q), CodeKey)
	tooMany := make([][]byte, MaxOwners+1)
	for i := range tooMany {
		var h [32]byte
		h[0] = byte(i + 1)
		tooMany[i] = h[:]
	}
	q = &wirepb.RecordPayload{Kind: retireKind, Seq: testSeq(1), SubjectSigningKey: a.pub[:], AcceptedOwnerAdds: tooMany}
	rawV2("genesis-retire-too-many-pinned", b, encoded(q), CodeKey)
	return f
}

func testEnvelopeVectors(t *testing.T) {
	var f envelopeFile
	readVector(t, "envelopes", &f)
	network := [32]byte(unhex(t, f.NetworkID))
	a := device("node-a")
	seen := make(map[Code]bool)
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			env := unhex(t, c.Envelope)
			s := New(network)
			applyOK(t, s, time.UnixMilli(f.Now), signed(t, a, network, payload(addKind, 1, a)))
			result, err := s.Apply([][]byte{env}, time.UnixMilli(f.Now))
			if err != nil {
				t.Fatal(err)
			}
			got := envelopeExpect{OK: result.Results[0].Accepted, Code: result.Results[0].Code}
			if got.OK {
				r, err := parse(env, network)
				if err != nil {
					t.Fatal(err)
				}
				id := sha256.Sum256(env)
				got.RecordID, got.Signer, got.Payload = hx(id[:]), hx(r.signer[:]), decodedVector(r.p)
			}
			equalVector(t, got, c.Expect)
		})
		seen[c.Expect.Code] = true
	}
	for _, code := range []Code{CodeSize, CodeVersion, CodeSignerKey, CodeSignature, CodeFieldUnknown, CodeFieldOrder, CodeFieldDuplicate, CodeWireType, CodeVarint, CodeDefaultEncoded, CodeTrailing, CodeKind, CodeFieldMissing, CodeFieldForbidden, CodeRange, CodeName, CodeMeta, CodeEndpoint, CodeKey, CodeGenesis, CodeExpired, CodeNotOwner} {
		if !seen[code] {
			t.Errorf("missing code %s", code)
		}
	}
}
