//go:build ignore

// Gen writes network-services.json, the vectors of
// spec/drafts/network-services.md. It uses the standard library alone, so
// that it leans on no code the vectors will test. check.mjs reads them with
// a reader of its own.
//
//	go run testdata/vectors/draft/gen.go testdata/vectors/draft/network-services.json
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
)

const now = uint64(1800000000000)

func seed(name string) []byte {
	h := sha256.Sum256([]byte("network-services draft vector " + name))
	return h[:]
}

func signer(name string) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(seed(name)) }

func public(name string) []byte { return signer(name).Public().(ed25519.PublicKey) }

func cat(parts ...any) []byte {
	var out []byte
	for _, part := range parts {
		switch v := part.(type) {
		case string:
			out = append(out, v...)
		case []byte:
			out = append(out, v...)
		case int:
			out = append(out, byte(v))
		case uint64:
			out = binary.BigEndian.AppendUint64(out, v)
		default:
			panic("cat")
		}
	}
	return out
}

func sized(s string) []byte { return cat(len(s), s) }

func hx(b []byte) string { return hex.EncodeToString(b) }

func networkID(domain string, key []byte) []byte {
	h := sha256.Sum256(cat(domain, " network v1", 0, key))
	return h[:]
}

type field struct {
	number int
	value  any
}

// payload encodes fields as they come, so a case can put them wrong.
func payload(fields ...field) []byte {
	var out []byte
	for _, f := range fields {
		switch v := f.value.(type) {
		case uint64:
			out = binary.AppendUvarint(out, uint64(f.number)<<3)
			out = binary.AppendUvarint(out, v)
		case string:
			out = binary.AppendUvarint(out, uint64(f.number)<<3|2)
			out = binary.AppendUvarint(out, uint64(len(v)))
			out = append(out, v...)
		case []byte:
			out = binary.AppendUvarint(out, uint64(f.number)<<3|2)
			out = binary.AppendUvarint(out, uint64(len(v)))
			out = append(out, v...)
		default:
			panic("payload")
		}
	}
	return out
}

type readCase struct {
	Name  string `json:"name"`
	Bytes string `json:"bytes"`
	Code  string `json:"code,omitempty"`
	App   string `json:"app,omitempty"`
}

func main() {
	owner, service := signer("owner"), signer("service")
	network := networkID("keywire", public("owner"))
	noise, node := seed("noise")[:32], seed("node")[:16]

	envelope := func(by ed25519.PrivateKey, body []byte) string {
		sig := ed25519.Sign(by, cat("keywire roster v1", 0, 1, network, body))
		return hx(cat(1, []byte(by.Public().(ed25519.PublicKey)), sig, body))
	}
	const day = uint64(86400000)
	serviceFields := func(app string, expires uint64) []field {
		return []field{{1, uint64(8)}, {2, now}, {3, noise}, {4, public("service")}, {5, expires}, {6, "files"}, {8, node}, {13, app}}
	}
	memberFields := []field{{1, uint64(1)}, {2, now}, {3, noise}, {5, now + 30*day}, {6, "phone"}, {13, "example.chat"}}
	swap := func(fields []field, i, j int) []field {
		out := append([]field(nil), fields...)
		out[i], out[j] = out[j], out[i]
		return out
	}
	nodeFields := func(ids ...any) []field {
		f := []field{{1, uint64(5)}, {2, now}, {6, "files"}, {9, "wss://relay.example/a"}}
		for _, id := range ids {
			f = append(f, field{14, id})
		}
		return f
	}
	records := []readCase{
		{Name: "service", Bytes: envelope(owner, payload(serviceFields("example.files", now+45*day)...)), App: "example.files"},
		{Name: "service, application of 64 bytes", Bytes: envelope(owner, payload(serviceFields(strings.Repeat("a", 64), now+day)...)), App: strings.Repeat("a", 64)},
		{Name: "service past 45 days", Bytes: envelope(owner, payload(serviceFields("example.files", now+45*day+1)...)), Code: "range"},
		{Name: "service without an application", Bytes: envelope(owner, payload(serviceFields("", now+day)[:7]...)), Code: "field_missing"},
		{Name: "service, empty application", Bytes: envelope(owner, payload(serviceFields("", now+day)...)), Code: "default_encoded"},
		{Name: "service, application of 65 bytes", Bytes: envelope(owner, payload(serviceFields(strings.Repeat("a", 65), now+day)...)), Code: "app"},
		{Name: "service, application in upper case", Bytes: envelope(owner, payload(serviceFields("Example", now+day)...)), Code: "app"},
		{Name: "service, application before its node", Bytes: envelope(owner, payload(swap(serviceFields("example.files", now+day), 6, 7)...)), Code: "field_order"},
		{Name: "service carrying a relay id", Bytes: envelope(owner, payload(append(serviceFields("example.files", now+day), field{14, seed("relay")})...)), Code: "field_forbidden"},
		{Name: "member with an application", Bytes: envelope(owner, payload(memberFields...)), App: "example.chat"},
		{Name: "member without one", Bytes: envelope(owner, payload(memberFields[:5]...))},
		{Name: "revoke with an application", Bytes: envelope(owner, payload(field{1, uint64(2)}, field{2, now}, field{3, noise}, field{13, "example.chat"})), Code: "field_forbidden"},
		{Name: "node record by a service", Bytes: envelope(service, payload(nodeFields(seed("relay"))...))},
		{Name: "node record, short relay id", Bytes: envelope(service, payload(nodeFields(seed("relay")[:31])...)), Code: "relay_id"},
		{Name: "node record, more relay ids than relays", Bytes: envelope(service, payload(nodeFields(seed("relay"), seed("relay 2"))...)), Code: "relay_id"},
		{Name: "member record by a service", Bytes: envelope(service, payload(memberFields...)), Code: "not_owner"},
		{Name: "revoke by a service", Bytes: envelope(service, payload(field{1, uint64(2)}, field{2, now}, field{3, seed("other")})), Code: "not_owner"},
		{Name: "service record by a service", Bytes: envelope(service, payload(serviceFields("example.files", now+day)...)), Code: "not_owner"},
		{Name: "owner-remove by a service", Bytes: envelope(service, payload(field{1, uint64(4)}, field{2, now}, field{4, public("other")})), Code: "not_owner"},
	}

	headers := []struct {
		Name    string `json:"name"`
		Bytes   string `json:"bytes"`
		OK      bool   `json:"ok"`
		App     string `json:"app,omitempty"`
		Service int    `json:"service,omitempty"`
		Data    string `json:"data,omitempty"`
	}{
		{"plain", hx(cat(10, 0, sized("example.chat"), 16, "hi")), true, "example.chat", 16, hx([]byte("hi"))},
		{"deflate stated", hx(cat(10, 1, sized("example.chat"), 16)), true, "example.chat", 16, ""},
		{"same service, another application", hx(cat(10, 0, sized("example.files"), 16)), true, "example.files", 16, ""},
		{"service 0 of an application", hx(cat(10, 0, sized("a"), 0)), true, "a", 0, ""},
		{"64 bytes", hx(cat(10, 0, sized(strings.Repeat("z", 64)), 255)), true, strings.Repeat("z", 64), 255, ""},
		{"65 bytes", hx(cat(10, 0, sized(strings.Repeat("z", 65)), 1)), false, "", 0, ""},
		{"empty name", hx(cat(10, 0, 0, 1)), false, "", 0, ""},
		{"upper case", hx(cat(10, 0, sized("Example"), 1)), false, "", 0, ""},
		{"NUL in the name", hx(cat(10, 0, sized("a\x00b"), 1)), false, "", 0, ""},
		{"no service", hx(cat(10, 0, sized("example.chat"))), false, "", 0, ""},
		{"an unnamed extension", hx(cat(16, 0, "hi")), false, "", 0, ""},
		{"an unnamed application stream", hx(cat(0, 0, "hi")), false, "", 0, ""},
	}

	statementV1 := func(purpose, data string) []byte {
		return ed25519.Sign(service, cat("keywire statement v1", 0, 1, network, sized(purpose), data))
	}
	statement := func(app, purpose, data string) []byte {
		sig := ed25519.Sign(service, cat("keywire statement v2", 0, 2, network, sized(app), sized(purpose), data))
		return cat(2, public("service"), sig, sized(app), sized(purpose), data)
	}
	good := statement("example.chat", "doc.approve", "synthetic")
	renamed := append([]byte(nil), good...)
	copy(renamed[98:], "example.mail")
	type statementCase struct {
		Name    string `json:"name"`
		Bytes   string `json:"bytes"`
		App     string `json:"expected_app"`
		Purpose string `json:"expected_purpose"`
		Code    string `json:"code,omitempty"`
	}
	statements := []statementCase{
		{"accepted", hx(good), "example.chat", "doc.approve", ""},
		{"verified for another application", hx(good), "example.mail", "doc.approve", "app"},
		{"another application written in", hx(renamed), "example.mail", "doc.approve", "signature"},
		{"another purpose", hx(good), "example.chat", "doc.reject", "purpose"},
		{"application and purpose split elsewhere", hx(cat(2, public("service"), good[33:97], sized("example.chatd"), sized("oc.approve"), "synthetic")), "example.chatd", "oc.approve", "signature"},
		{"version 1", hx(cat(1, public("service"), statementV1("doc.approve", "synthetic"), sized("doc.approve"), "synthetic")), "example.chat", "doc.approve", "version"},
		{"version 1 signature under version 2", hx(cat(2, public("service"), statementV1("doc.approve", "synthetic"), sized("example.chat"), sized("doc.approve"), "synthetic")), "example.chat", "doc.approve", "signature"},
		{"no application", hx(cat(2, public("service"), good[33:97], 0, sized("doc.approve"))), "example.chat", "doc.approve", "app"},
	}

	type domainCase struct {
		Name   string `json:"name"`
		Domain string `json:"domain"`
		Key    string `json:"genesis_pub"`
		ID     string `json:"network_id"`
		OK     bool   `json:"ok"`
	}
	domains := []domainCase{
		{"default", "keywire", hx(public("owner")), hx(network), true},
		{"a Network's own", "example", hx(public("owner")), hx(networkID("example", public("owner"))), true},
		{"a false domain", "example", hx(public("owner")), hx(network), false},
		{"another key", "keywire", hx(public("service")), hx(network), false},
		{"a space in the domain", "key wire", hx(public("owner")), hx(networkID("key wire", public("owner"))), false},
	}

	type prologueCase struct {
		Pattern  int    `json:"pattern"`
		Prologue string `json:"prologue"`
	}
	var prologues []prologueCase
	for _, pattern := range []int{0x11, 0x12, 0x13, 0x15} {
		prologues = append(prologues, prologueCase{pattern, hx(cat("keywire", 0, 1, pattern, network))})
	}
	prologues = append(prologues, prologueCase{6, hx(cat("keywire", 0, 1, 6))})

	relay := func(name string) string { return hx(public(name)) }
	permit := func(expires uint64, hops int, audience ...string) string {
		body := cat(now, expires, public("relay b"), hops, len(audience))
		for _, name := range audience {
			body = append(body, public(name)...)
		}
		return hx(cat(1, public("relay c"), ed25519.Sign(signer("relay c"), cat("keywire relay permit v1", 0, body)), body))
	}
	hour := uint64(3600000)
	anyone, onlyA := permit(now+hour, 1), permit(now+hour, 1, "relay a")
	altered, _ := hex.DecodeString(anyone)
	altered[97+48] = 3
	type tunnelCase struct {
		Name   string   `json:"name"`
		Permit string   `json:"permit,omitempty"`
		Now    uint64   `json:"now"`
		Path   []string `json:"path"`
		OK     bool     `json:"ok"`
	}
	path := func(names ...string) []string {
		out := []string{}
		for _, name := range names {
			out = append(out, relay(name))
		}
		return out
	}
	// Each is the check relay C makes of a tunnel to itself.
	tunnels := []tunnelCase{
		{"a peer itself", "", now, path("relay b"), true},
		{"through a peer, any origin", anyone, now, path("relay a", "relay b"), true},
		{"through a peer, a named origin", onlyA, now, path("relay a", "relay b"), true},
		{"an origin not named", onlyA, now, path("relay d", "relay b"), false},
		{"without a permit", "", now, path("relay a", "relay b"), false},
		{"one relay too many", anyone, now, path("relay d", "relay a", "relay b"), false},
		{"two relays allowed", permit(now+hour, 2), now, path("relay d", "relay a", "relay b"), true},
		{"expired", anyone, now + hour, path("relay a", "relay b"), false},
		{"over 24 hours ahead", permit(now+24*hour+1, 1), now, path("relay a", "relay b"), false},
		{"altered hops", hx(altered), now, path("relay d", "relay a", "relay b"), false},
		{"through a relay the permit does not name", anyone, now, path("relay a", "relay d"), false},
		{"a loop through C", permit(now+hour, 3), now, path("relay c", "relay b"), false},
		{"a relay twice", permit(now+hour, 3), now, path("relay b", "relay a", "relay b"), false},
		{"no path", anyone, now, path(), false},
	}
	cardBody := cat(seed("relay c noise"), now+hour)
	card := cat(1, public("relay c"), ed25519.Sign(signer("relay c"), cat("keywire relay card v1", 0, cardBody)), cardBody)

	// What a dialer sends as the pattern of each dial, after the events
	// before it (section 8.2).
	type step struct {
		Event string `json:"event"`
		Dials int    `json:"then_dials"`
	}
	type dialerCase struct {
		Name      string `json:"name"`
		LegacyApp bool   `json:"legacy_app"`
		Service   bool   `json:"service_record"`
		Steps     []step `json:"steps"`
	}
	dialer := []dialerCase{
		{"learns and stays", true, false, []step{{"start", 1}, {"completed_with_bit_3", 0x11}, {"timeout", 0x11}, {"closed", 0x11}, {"decrypt_failed", 0x11}, {"replayed_message_1_without_bit_3", 0x11}}},
		{"an older peer", true, false, []step{{"start", 1}, {"completed_without_bit_3", 1}, {"timeout", 1}, {"completed_with_bit_3", 0x11}}},
		{"a peer that went back", true, false, []step{{"start", 1}, {"completed_with_bit_3", 0x11}, {"completed_without_bit_3", 1}}},
		{"a service", true, true, []step{{"start", 0x11}, {"timeout", 0x11}, {"closed", 0x11}}},
		{"no legacy application", false, false, []step{{"start", 0x11}, {"timeout", 0x11}, {"completed_without_bit_3", 0x11}}},
	}

	out := map[string]any{
		"network_id": hx(network), "now": now,
		"keys":      map[string]string{"owner": hx(public("owner")), "service": hx(public("service")), "relay_b": relay("relay b"), "relay_c": relay("relay c")},
		"prologues": prologues, "domains": domains, "records": records, "stream_headers": headers,
		"statements": statements, "relay_card": hx(card), "relay_tunnels": tunnels, "dialer": dialer,
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(os.Args[1], append(b, '\n'), 0o644); err != nil {
		panic(err)
	}
}
