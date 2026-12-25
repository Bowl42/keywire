package roster

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/wirepb"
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
	Pinned    []string `json:"pinned_owner_adds,omitempty"`
	App       string   `json:"app,omitempty"`
	RelayIDs  []string `json:"relay_ids,omitempty"`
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
	var pinned, relayIDs []string
	for _, pin := range p.PinnedOwnerAdds {
		pinned = append(pinned, hx(pin))
	}
	for _, id := range p.RelayIds {
		relayIDs = append(relayIDs, hx(id))
	}
	return &payloadVector{int32(p.Kind), p.Seq, hx(p.SubjectNoiseKey), hx(p.SubjectSigningKey), p.ExpiresMs, p.Name, p.Endpoints, hx(p.NodeId), p.Relays, hx(p.Meta), p.Temporary, pinned, p.App, relayIDs}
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
	raw := func(name string, p []byte, code Code) { add(name, signPayload(a.priv, network, p), code) }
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
	add(fmt.Sprintf("payload-%d", MaxPayloadSize+1), signPayload(a.priv, network, make([]byte, MaxPayloadSize+1)), CodeSize)
	raw("minimum-envelope-truncated-field", []byte{8}, CodeTrailing)
	raw("maximum-envelope-unknown-field", make([]byte, MaxPayloadSize), CodeFieldUnknown)
	altered := bytes.Clone(base)
	altered[0] = 2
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
	add("wrong-network", signPayload(a.priv, [32]byte{}, base[97:]), CodeSignature)
	p := encoded(payload(memberKind, 1, phone))
	raw("unknown-field", append(bytes.Clone(p), 0x78, 1), CodeFieldUnknown)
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
	raw("kind-nine", []byte{8, 9}, CodeKind)
	raw("kind-seven-missing-fields", []byte{8, 7}, CodeFieldMissing)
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
	retireVectors(t, a, b, phone, network, add, raw)
	// The fullest member record: every field at its bound.
	q = payload(memberKind, 1, phone)
	q.Seq, q.ExpiresMs = MaxInteger-uint64(MaxMemberLifetime.Milliseconds()), MaxInteger
	q.SubjectSigningKey = phone.pub[:]
	q.Name = strings.Repeat("m", MaxNameSize)
	q.Meta = bytes.Repeat([]byte{0x5a}, MaxMeta)
	q.Temporary = true
	q.App = strings.Repeat("p", MaxApp)
	fullestMember := valid(q)
	if len(fullestMember) != 578 {
		t.Fatalf("the fullest member record is %d bytes", len(fullestMember))
	}
	add("valid-member-at-field-limits", fullestMember, "")
	serviceVectors(t, a, b, phone, network, add, raw)
	return f
}

// serviceVectors are the service record, app and relay_ids cases.
func serviceVectors(t *testing.T, a, b, phone identity, network [32]byte, add func(string, []byte, Code), raw func(string, []byte, Code)) {
	with := func(kind wirepb.RecordKind, change func(*wirepb.RecordPayload)) *wirepb.RecordPayload {
		p := payload(kind, 1, phone)
		change(p)
		return p
	}
	valid := func(name string, p *wirepb.RecordPayload) { add(name, signed(t, a, network, p), "") }
	valid("valid-service", payload(serviceKind, 1, phone))
	valid("valid-service-at-field-limits", with(serviceKind, func(p *wirepb.RecordPayload) {
		p.Seq = MaxInteger - uint64(MaxServiceLifetime.Milliseconds())
		p.ExpiresMs = MaxInteger
		p.Name = strings.Repeat("s", MaxNameSize)
		p.Meta = bytes.Repeat([]byte{0x5a}, MaxMeta)
		p.App = strings.Repeat("p", MaxApp)
	}))
	bad := func(name string, kind wirepb.RecordKind, code Code, change func(*wirepb.RecordPayload)) {
		raw(name, encoded(with(kind, change)), code)
	}
	bad("service-lives-too-long", serviceKind, CodeRange, func(p *wirepb.RecordPayload) {
		p.ExpiresMs = p.Seq + uint64(MaxServiceLifetime.Milliseconds()) + 1
	})
	bad("service-without-app", serviceKind, CodeFieldMissing, func(p *wirepb.RecordPayload) { p.App = "" })
	bad("service-without-signing-key", serviceKind, CodeFieldMissing, func(p *wirepb.RecordPayload) { p.SubjectSigningKey = nil })
	bad("service-without-node-id", serviceKind, CodeFieldMissing, func(p *wirepb.RecordPayload) { p.NodeId = nil })
	bad("service-without-expiry", serviceKind, CodeFieldMissing, func(p *wirepb.RecordPayload) { p.ExpiresMs = 0 })
	bad("service-with-relays", serviceKind, CodeFieldForbidden, func(p *wirepb.RecordPayload) { p.Relays = []string{"ws://a"} })
	bad("service-with-endpoints", serviceKind, CodeFieldForbidden, func(p *wirepb.RecordPayload) { p.Endpoints = []string{"ws://a"} })
	bad("service-temporary", serviceKind, CodeFieldForbidden, func(p *wirepb.RecordPayload) { p.Temporary = true })
	bad("service-with-relay-id", serviceKind, CodeFieldForbidden, func(p *wirepb.RecordPayload) { p.RelayIds = [][]byte{phone.noise[:]} })
	bad("app-too-long", serviceKind, CodeApp, func(p *wirepb.RecordPayload) { p.App = strings.Repeat("p", MaxApp+1) })
	for _, c := range []struct{ name, value string }{{"app-upper-case", "Example"}, {"app-space", "a b"}, {"app-slash", "a/b"}, {"app-NUL", "a\x00"}, {"app-non-ASCII", "\u00e9"}} {
		bad(c.name, serviceKind, CodeApp, func(p *wirepb.RecordPayload) { p.App = c.value })
	}
	// Field 13 is app, and an empty one is not left out but encoded.
	raw("app-empty", append(encoded(payload(memberKind, 1, phone)), 0x6a, 0), CodeDefaultEncoded)
	raw("app-twice", append(encoded(payload(serviceKind, 1, b)), 0x6a, 1, 'a'), CodeFieldDuplicate)
	valid("valid-member-with-app", with(memberKind, func(p *wirepb.RecordPayload) { p.App = "example.chat" }))
	for _, kind := range []wirepb.RecordKind{revokeKind, addKind, removeKind, nodeKind, networkKind, retireKind} {
		name := strings.ToLower(strings.TrimPrefix(kind.String(), "RECORD_KIND_"))
		bad(name+"-with-app", kind, CodeFieldForbidden, func(p *wirepb.RecordPayload) { p.App = "example.chat" })
	}
	relayed := func(ids int, size int) func(*wirepb.RecordPayload) {
		return func(p *wirepb.RecordPayload) {
			p.Relays = []string{"ws://a", "ws://b"}
			for i := range ids {
				p.RelayIds = append(p.RelayIds, bytes.Repeat([]byte{byte(i + 1)}, size))
			}
		}
	}
	valid("valid-node-with-relay-ids", with(nodeKind, relayed(2, RelayIDSize)))
	bad("relay-ids-fewer-than-relays", nodeKind, CodeRelayID, relayed(1, RelayIDSize))
	bad("relay-ids-three", nodeKind, CodeRelayID, relayed(3, RelayIDSize))
	bad("relay-id-short", nodeKind, CodeRelayID, relayed(2, RelayIDSize-1))
	bad("relay-id-empty", nodeKind, CodeDefaultEncoded, relayed(2, 0))
	bad("relay-ids-without-relays", nodeKind, CodeRelayID, func(p *wirepb.RecordPayload) { p.RelayIds = [][]byte{phone.noise[:]} })
	bad("member-with-relay-id", memberKind, CodeFieldForbidden, func(p *wirepb.RecordPayload) { p.RelayIds = [][]byte{phone.noise[:]} })
	add("service-by-a-non-owner", signed(t, b, network, payload(serviceKind, 1, b)), CodeNotOwner)
	// A service record is kept for 52 days from its seq, lapsed or not.
	kept := uint64((MaxServiceLifetime + MemberRetention).Milliseconds())
	lapsed := func(seq uint64) []byte {
		return signed(t, a, network, with(serviceKind, func(p *wirepb.RecordPayload) { p.Seq, p.ExpiresMs = seq, seq+1000 }))
	}
	add("lapsed-service-still-kept", lapsed(testSeq(0)-kept), "")
	add("expired-service", lapsed(testSeq(0)-kept-1), CodeExpired)
}

// retireVectors are the genesis-retire cases: the checks on its pins, in
// the order they are made, and on whom it retires.
func retireVectors(t *testing.T, a, b, phone identity, network [32]byte, add func(string, []byte, Code), raw func(string, []byte, Code)) {
	pin := func(i int) []byte { return bytes.Repeat([]byte{byte(i)}, 32) }
	pins := func(n int) [][]byte {
		out := make([][]byte, n)
		for i := range out {
			out[i] = pin(i + 1)
		}
		return out
	}
	q := payload(retireKind, 1, a)
	add("retire-by-genesis", signed(t, a, network, q), CodeGenesis)
	add("retire-non-owner", signed(t, b, network, q), CodeNotOwner)
	q = payload(retireKind, 1, b)
	add("retire-not-genesis", signed(t, a, network, q), CodeGenesis)
	q = payload(retireKind, 1, a)
	q.Seq, q.PinnedOwnerAdds = MaxInteger, pins(MaxPins)
	most := signed(t, b, network, q)
	if len(most) != 1230 {
		t.Fatalf("the fullest genesis-retire is %d bytes", len(most))
	}
	add("retire-at-pin-limit", most, CodeNotOwner)
	q.Seq, q.PinnedOwnerAdds = testSeq(1), pins(MaxPins+1)
	raw("retire-too-many-pins", encoded(q), CodePin)
	q.PinnedOwnerAdds = [][]byte{pin(2), pin(1)}
	raw("retire-pins-descending", encoded(q), CodePin)
	q.PinnedOwnerAdds = [][]byte{pin(1), pin(1)}
	raw("retire-pin-repeated", encoded(q), CodePin)
	q.PinnedOwnerAdds = [][]byte{pin(1)[:31]}
	raw("retire-pin-short", encoded(q), CodeKey)
	q.PinnedOwnerAdds = [][]byte{append(pin(1), 1)}
	raw("retire-pin-long", encoded(q), CodeKey)
	q.PinnedOwnerAdds = [][]byte{pin(2), pin(1)[:31]}
	raw("retire-pin-short-before-order", encoded(q), CodeKey)
	pins33 := append(pins(MaxPins), pin(0))
	q.PinnedOwnerAdds = pins33
	raw("retire-pin-count-before-order", encoded(q), CodePin)
	q.PinnedOwnerAdds = nil
	raw("retire-without-pins", encoded(q), CodeFieldMissing)
	raw("retire-pin-empty", append(encoded(q), 0x62, 0), CodeDefaultEncoded)
	q = payload(retireKind, 1, a)
	q.SubjectNoiseKey = phone.noise[:]
	raw("retire-with-noise-key", encoded(q), CodeFieldForbidden)
	q = payload(memberKind, 1, phone)
	q.PinnedOwnerAdds = pins(1)
	raw("member-with-pins", encoded(q), CodeFieldForbidden)
	q = payload(removeKind, 1, b)
	q.PinnedOwnerAdds = pins(1)
	raw("owner-remove-with-pins", encoded(q), CodeFieldForbidden)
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
	for _, code := range []Code{CodeSize, CodeVersion, CodeSignerKey, CodeSignature, CodeFieldUnknown, CodeFieldOrder, CodeFieldDuplicate, CodeWireType, CodeVarint, CodeDefaultEncoded, CodeTrailing, CodeKind, CodeFieldMissing, CodeFieldForbidden, CodeRange, CodeName, CodeMeta, CodeEndpoint, CodeKey, CodePin, CodeApp, CodeRelayID, CodeGenesis, CodeExpired, CodeNotOwner} {
		if !seen[code] {
			t.Errorf("missing code %s", code)
		}
	}
}
