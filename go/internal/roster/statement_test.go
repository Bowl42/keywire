package roster

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/domain"
)

const statementVectorDir = "../../../testdata/vectors/statement"

type statementSigned struct {
	Name      string `json:"name"`
	Seed      string `json:"seed"`
	Domain    string `json:"domain,omitempty"`
	NetworkID string `json:"network_id"`
	Purpose   string `json:"purpose"`
	Data      string `json:"data"`
	Statement string `json:"statement"`
	ID        string `json:"id"`
}

type statementRead struct {
	OK      bool   `json:"ok"`
	Code    Code   `json:"code,omitempty"`
	Signer  string `json:"signer,omitempty"`
	Purpose string `json:"purpose,omitempty"`
	Data    string `json:"data,omitempty"`
}

type statementReadCase struct {
	Name      string        `json:"name"`
	Statement string        `json:"statement"`
	Expect    statementRead `json:"expect"`
}

type signatoryVector struct {
	OK    bool   `json:"ok"`
	Code  Code   `json:"code,omitempty"`
	Role  Role   `json:"role,omitempty"`
	Noise string `json:"noise,omitempty"`
	Name  string `json:"name,omitempty"`
	Node  string `json:"node,omitempty"`
}

type statementVerifyCase struct {
	Name      string          `json:"name"`
	Roster    []string        `json:"roster"`
	Now       int64           `json:"now"`
	Statement string          `json:"statement"`
	Purpose   string          `json:"purpose"`
	Expect    signatoryVector `json:"expect"`
	// SignerProof is what the roster gives as the proof of the
	// statement's signer.
	SignerProof []string `json:"signer_proof"`
	want        Code
}

type statementProofCase struct {
	Name      string          `json:"name"`
	Domain    string          `json:"domain,omitempty"`
	Now       int64           `json:"now"`
	Statement string          `json:"statement"`
	Purpose   string          `json:"purpose"`
	Proof     []string        `json:"proof"`
	Expect    signatoryVector `json:"expect"`
	want      Code
}

type statementFile struct {
	NetworkID string                `json:"network_id"`
	Keys      []vectorKey           `json:"keys"`
	Signed    []statementSigned     `json:"signed"`
	Read      []statementReadCase   `json:"read"`
	Verify    []statementVerifyCase `json:"verify"`
	Proofs    []statementProofCase  `json:"proofs"`
}

func signatoryOf(s Signatory, err error) signatoryVector {
	if err != nil {
		return signatoryVector{Code: codeOf(err)}
	}
	v := signatoryVector{OK: true, Role: s.Role, Noise: hx(s.Noise[:]), Name: s.Name}
	if s.Role == RoleOwner {
		v.Node = hx(s.Node[:])
	}
	return v
}

// encoded is st's bytes, for a statement known to be within its bounds.
func (st Statement) encoded() []byte {
	b, err := st.Bytes()
	if err != nil {
		panic(err)
	}
	return b
}

func mustStatement(t testing.TB, k identity, network [32]byte, purpose string, data []byte, ds ...domain.Domain) Statement {
	t.Helper()
	st, err := SignStatement(k.priv, network, purpose, data, ds...)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// verifyBytes reads a statement and verifies it against s, as a vector
// case runs.
func verifyBytes(s *State, network [32]byte, b []byte, purpose string, now time.Time) (Signatory, error) {
	st, err := ParseStatement(b)
	if err != nil {
		return Signatory{}, err
	}
	if err := CheckStatement(st, network, purpose, s.domain); err != nil {
		return Signatory{}, err
	}
	return s.StatementSigner(st.Signer, now)
}

func proofBytes(network [32]byte, b []byte, purpose string, proof [][]byte, now time.Time, ds ...domain.Domain) (Signatory, error) {
	st, err := ParseStatement(b)
	if err != nil {
		return Signatory{}, err
	}
	return VerifyStatementProof(network, st, purpose, proof, now, ds...)
}

func hexes(envs [][]byte) []string {
	out := make([]string, 0, len(envs))
	for _, e := range envs {
		out = append(out, hx(e))
	}
	return out
}

func unhexes(t testing.TB, hs []string) [][]byte {
	out := make([][]byte, 0, len(hs))
	for _, h := range hs {
		out = append(out, unhex(t, h))
	}
	return out
}

// signingMember is a member record of subject naming signing.
func signingMember(t testing.TB, signer identity, network [32]byte, seq uint64, subject identity, signing []byte) []byte {
	p := payload(memberKind, seq, subject)
	p.SubjectSigningKey = signing
	return signed(t, signer, network, p)
}

// statementVectors builds every case with the code it must give.
func statementVectors(t testing.TB) statementFile {
	a, b, c := device("node-a"), device("node-b"), device("node-c")
	phone, phone2, stranger := device("phone-1"), device("phone-2"), device("phone-unknown")
	network := NetworkID(a.pub)
	f := statementFile{NetworkID: hx(network[:]), Keys: namedKeys(a, b, c, phone, phone2, stranger)}
	other, _ := domain.New("example.other")

	// Signing, from fixed seeds.
	sign := func(name string, k identity, net [32]byte, purpose string, data []byte, ds ...domain.Domain) {
		st := mustStatement(t, k, net, purpose, data, ds...)
		id := sha256.Sum256(st.encoded())
		c := statementSigned{Name: name, Seed: hx(k.seed[:]), NetworkID: hx(net[:]), Purpose: purpose, Data: hx(data), Statement: hx(st.encoded()), ID: hx(id[:])}
		if len(ds) > 0 {
			c.Domain = ds[0].String()
		}
		f.Signed = append(f.Signed, c)
	}
	sign("empty-data", phone, network, "doc.approve", nil)
	sign("short-purpose", phone, network, "a", []byte{0})
	sign("longest", phone, network, strings.Repeat("z", MaxPurpose), bytes.Repeat([]byte{0xa5}, MaxStatementData))
	sign("owner", a, network, "doc.approve.sha256", bytes.Repeat([]byte{1}, 32))
	sign("other-domain", phone, network, "doc.approve", []byte("x"), other)
	sign("other-network", phone, NetworkID(b.pub), "doc.approve", []byte("x"))

	// Reading.
	good := mustStatement(t, phone, network, "doc.approve", []byte("hello")).encoded()
	read := func(name string, b []byte, want Code) {
		e := statementRead{Code: want}
		st, err := ParseStatement(b)
		if codeOf(err) != want {
			t.Fatalf("read %s: %v, want %s", name, err, want)
		}
		if err == nil {
			e = statementRead{OK: true, Signer: hx(st.Signer[:]), Purpose: st.Purpose, Data: hx(st.Data)}
		}
		f.Read = append(f.Read, statementReadCase{name, hx(b), e})
	}
	read("valid", good, "")
	read("smallest", mustStatement(t, phone, network, "a", nil).encoded(), "")
	read("largest", mustStatement(t, phone, network, strings.Repeat("z", MaxPurpose), make([]byte, MaxStatementData)).encoded(), "")
	read("too-short", good[:MinStatementSize-1], CodeSize)
	read("too-long", make([]byte, MaxStatementSize+1), CodeSize)
	altered := bytes.Clone(good)
	altered[0] = 2
	read("version", altered, CodeVersion)
	altered = bytes.Clone(good)
	altered[StatementHeaderSize] = 0
	read("purpose-empty", altered, CodePurpose)
	altered = bytes.Clone(good)
	altered[StatementHeaderSize] = MaxPurpose + 1
	read("purpose-too-long", append(altered, make([]byte, 64)...), CodePurpose)
	altered = bytes.Clone(good)
	altered[StatementHeaderSize] = byte(len(good) - StatementHeaderSize)
	read("purpose-past-end", altered, CodePurpose)
	// A slice, not a map: the vectors are written in this order.
	for _, c := range []struct {
		name string
		b    byte
	}{{"purpose-uppercase", 'D'}, {"purpose-space", ' '}, {"purpose-slash", '/'}, {"purpose-nul", 0}} {
		altered = bytes.Clone(good)
		altered[StatementHeaderSize+1] = c.b
		read(c.name, altered, CodePurpose)
	}
	read("data-too-long", append(append(bytes.Clone(good[:StatementHeaderSize]), 1, 'a'), make([]byte, MaxStatementData+1)...), CodeData)

	// Verifying against rosters.
	genesis := signed(t, a, network, payload(addKind, 1, a))
	ab := signed(t, a, network, payload(addKind, 2, b))
	now := testNow
	purpose := "doc.approve"
	byPhone := mustStatement(t, phone, network, purpose, []byte("hello")).encoded()
	verify := func(name string, roster [][]byte, at time.Time, st []byte, purpose string, want Code) {
		s, _, err := Restore(network, roster, at)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := signatoryOf(verifyBytes(s, network, st, purpose, at))
		if got.Code != want {
			t.Fatalf("verify %s: %+v, want %s", name, got, want)
		}
		var proof [][]byte
		if parsed, err := ParseStatement(st); err == nil {
			proof = s.SignerProof(parsed.Signer, at)
		}
		f.Verify = append(f.Verify, statementVerifyCase{Name: name, Roster: hexes(roster), Now: at.UnixMilli(), Statement: hx(st), Purpose: purpose, Expect: got, SignerProof: hexes(proof), want: want})
	}
	member := signingMember(t, a, network, 10, phone, phone.pub[:])
	verify("member", [][]byte{genesis, member}, now, byPhone, purpose, "")
	verify("owner-genesis", [][]byte{genesis}, now, mustStatement(t, a, network, purpose, nil).encoded(), purpose, "")
	verify("owner-through-chain", [][]byte{genesis, ab}, now, mustStatement(t, b, network, purpose, nil).encoded(), purpose, "")
	verify("member-through-chain", [][]byte{genesis, ab, signingMember(t, b, network, 10, phone, phone.pub[:])}, now, byPhone, purpose, "")
	verify("purpose-other", [][]byte{genesis, member}, now, byPhone, "doc.reject", CodePurpose)
	flipped := bytes.Clone(byPhone)
	flipped[40] ^= 1
	verify("signature-flipped", [][]byte{genesis, member}, now, flipped, purpose, CodeSignature)
	verify("purpose-before-signature", [][]byte{genesis, member}, now, flipped, "doc.reject", CodePurpose)
	verify("purpose-before-standing", [][]byte{genesis}, now, byPhone, "doc.reject", CodePurpose)
	smallOrder := bytes.Clone(byPhone)
	copy(smallOrder[1:33], smallOrderKeys[2][:])
	verify("signer-small-order", [][]byte{genesis, member}, now, smallOrder, purpose, CodeSignerKey)
	verify("other-network", [][]byte{genesis, member}, now, mustStatement(t, phone, NetworkID(b.pub), purpose, []byte("hello")).encoded(), purpose, CodeSignature)
	verify("other-domain", [][]byte{genesis, member}, now, mustStatement(t, phone, network, purpose, []byte("hello"), other).encoded(), purpose, CodeSignature)
	verify("unknown-key", [][]byte{genesis, member}, now, mustStatement(t, stranger, network, purpose, nil).encoded(), purpose, CodeNotSigner)
	verify("member-without-key", [][]byte{genesis, signed(t, a, network, payload(memberKind, 10, phone))}, now, byPhone, purpose, CodeNotSigner)
	longer := payload(memberKind, 11, phone)
	longer.ExpiresMs += 3600000
	verify("lower-record-key-not-counting", [][]byte{genesis, member, signed(t, a, network, longer)}, now, byPhone, purpose, CodeNotSigner)
	longer.SubjectSigningKey = phone2.pub[:]
	replaced := signed(t, a, network, longer)
	verify("key-replaced-old", [][]byte{genesis, member, replaced}, now, byPhone, purpose, CodeNotSigner)
	verify("key-replaced-new", [][]byte{genesis, member, replaced}, now, mustStatement(t, phone2, network, purpose, nil).encoded(), purpose, "")
	verify("conflict-two-members", [][]byte{genesis, member, signingMember(t, a, network, 11, phone2, phone.pub[:])}, now, byPhone, purpose, CodeConflict)
	verify("conflict-member-and-owner", [][]byte{genesis, ab, signingMember(t, a, network, 10, phone, b.pub[:])}, now, mustStatement(t, b, network, purpose, nil).encoded(), purpose, CodeConflict)
	removeB := signed(t, a, network, payload(removeKind, 20, b))
	verify("conflict-member-and-removed-owner", [][]byte{genesis, ab, removeB, signingMember(t, a, network, 21, phone, b.pub[:])}, now, mustStatement(t, b, network, purpose, nil).encoded(), purpose, CodeConflict)
	verify("conflict-ends-on-revoke", [][]byte{genesis, member, signingMember(t, a, network, 11, phone2, phone.pub[:]), signed(t, a, network, payload(revokeKind, 12, phone2))}, now, byPhone, purpose, "")
	// A member record of an owner's Noise key gives it no member key.
	ownerNoise := payload(memberKind, 10, b)
	ownerNoise.SubjectSigningKey = phone.pub[:]
	verify("owner-noise-member-record", [][]byte{genesis, ab, signed(t, a, network, ownerNoise)}, now, byPhone, purpose, CodeNotSigner)
	verify("revoked", [][]byte{genesis, member, signed(t, a, network, payload(revokeKind, 11, phone))}, now, byPhone, purpose, CodeNotSigner)
	verify("chain-removed", [][]byte{genesis, ab, signingMember(t, b, network, 10, phone, phone.pub[:]), removeB}, now, byPhone, purpose, CodeNotSigner)
	expiring := payload(memberKind, 10, phone)
	expiring.SubjectSigningKey = phone.pub[:]
	expiring.ExpiresMs = uint64(now.UnixMilli()) + 1
	verify("expires-after-now", [][]byte{genesis, signed(t, a, network, expiring)}, now, byPhone, purpose, "")
	expiring.ExpiresMs = uint64(now.UnixMilli())
	verify("expires-at-now", [][]byte{genesis, signed(t, a, network, expiring)}, now, byPhone, purpose, CodeNotSigner)
	expiring.ExpiresMs = uint64(now.Add(-time.Minute).UnixMilli())
	verify("expired-within-grace", [][]byte{genesis, signed(t, a, network, expiring)}, now, byPhone, purpose, CodeNotSigner)
	// c and b under one NodeID: neither owner stands.
	conflicted := payload(addKind, 6, c)
	conflicted.NodeId = b.node[:]
	verify("owner-node-conflict", [][]byte{genesis, ab, signed(t, a, network, conflicted)}, now, mustStatement(t, b, network, purpose, nil).encoded(), purpose, CodeNotSigner)

	// Verifying from proofs.
	memberRoster, _, err := Restore(network, [][]byte{genesis, ab, signingMember(t, b, network, 10, phone, phone.pub[:])}, now)
	if err != nil {
		t.Fatal(err)
	}
	memberProof := memberRoster.SignerProof(phone.pub, now)
	if len(memberProof) != 3 {
		t.Fatalf("member proof of %d records", len(memberProof))
	}
	ownerProof := memberRoster.SignerProof(b.pub, now)
	prove := func(name string, st []byte, purpose string, proof [][]byte, at time.Time, want Code, ds ...domain.Domain) {
		got := signatoryOf(proofBytes(network, st, purpose, proof, at, ds...))
		if got.Code != want {
			t.Fatalf("proof %s: %+v, want %s", name, got, want)
		}
		c := statementProofCase{Name: name, Now: at.UnixMilli(), Statement: hx(st), Purpose: purpose, Proof: hexes(proof), Expect: got, want: want}
		if len(ds) > 0 {
			c.Domain = ds[0].String()
		}
		f.Proofs = append(f.Proofs, c)
	}
	byB := mustStatement(t, b, network, purpose, nil).encoded()
	prove("member", byPhone, purpose, memberProof, now, "")
	prove("owner", byB, purpose, ownerProof, now, "")
	prove("genesis", mustStatement(t, a, network, purpose, nil).encoded(), purpose, [][]byte{genesis}, now, "")
	prove("purpose-other", byPhone, "doc.reject", memberProof, now, CodePurpose)
	prove("signature-before-proof", flipped, purpose, nil, now, CodeSignature)
	tampered := hexes(memberProof)
	tamperedProof := unhexes(t, tampered)
	tamperedProof[0][len(tamperedProof[0])-1] ^= 1
	prove("record-flipped", byPhone, purpose, tamperedProof, now, CodeProof)
	prove("chain-link-removed", byPhone, purpose, [][]byte{memberProof[0], memberProof[2]}, now, CodeProof)
	prove("no-records", byPhone, purpose, nil, now, CodeProof)
	seventeen := make([][]byte, MaxSignerProof+1)
	for i := range seventeen {
		seventeen[i] = genesis
	}
	prove("seventeen-records", mustStatement(t, a, network, purpose, nil).encoded(), purpose, seventeen, now, CodeProof)
	prove("record-too-long", byPhone, purpose, [][]byte{memberProof[0], memberProof[1], append(bytes.Clone(memberProof[2]), make([]byte, MaxEnvelopeSize+1-len(memberProof[2]))...)}, now, CodeProof)
	foreign := NetworkID(c.pub)
	prove("records-of-another-network", byPhone, purpose, [][]byte{signed(t, c, foreign, payload(addKind, 1, c)), signingMember(t, c, foreign, 10, phone, phone.pub[:])}, now, CodeProof)
	prove("records-of-another-domain", mustStatement(t, phone, network, purpose, []byte("hello"), other).encoded(), purpose, memberProof, now, CodeProof, other)
	prove("statement-of-another-key", mustStatement(t, phone2, network, purpose, nil).encoded(), purpose, memberProof, now, CodeNotSigner)
	prove("member-expired-at-now", byPhone, purpose, memberProof, now.Add(time.Hour), CodeNotSigner)
	return f
}

func TestStatementVectors(t *testing.T) {
	want, err := json.MarshalIndent(statementVectors(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if *update {
		if err := os.MkdirAll(statementVectorDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(statementVectorDir, "statements.json"), want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var f statementFile
	b, err := os.ReadFile(filepath.Join(statementVectorDir, "statements.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, want) {
		t.Fatal("statement vectors are stale: go test ./internal/roster -run TestStatementVectors -update")
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	network := [32]byte(unhex(t, f.NetworkID))
	for _, c := range f.Signed {
		t.Run("signed/"+c.Name, func(t *testing.T) {
			priv := ed25519.NewKeyFromSeed(unhex(t, c.Seed))
			var ds []domain.Domain
			if c.Domain != "" {
				d, _ := domain.New(c.Domain)
				ds = append(ds, d)
			}
			st, err := SignStatement(priv, [32]byte(unhex(t, c.NetworkID)), c.Purpose, unhex(t, c.Data), ds...)
			if err != nil {
				t.Fatal(err)
			}
			id := sha256.Sum256(st.encoded())
			equalVector(t, []string{hx(st.encoded()), hx(id[:])}, []string{c.Statement, c.ID})
		})
	}
	for _, c := range f.Read {
		t.Run("read/"+c.Name, func(t *testing.T) {
			got := statementRead{}
			st, err := ParseStatement(unhex(t, c.Statement))
			if err != nil {
				got.Code = codeOf(err)
			} else {
				got = statementRead{OK: true, Signer: hx(st.Signer[:]), Purpose: st.Purpose, Data: hx(st.Data)}
			}
			equalVector(t, got, c.Expect)
		})
	}
	for _, c := range f.Verify {
		t.Run("verify/"+c.Name, func(t *testing.T) {
			now := time.UnixMilli(c.Now)
			s, _, err := Restore(network, unhexes(t, c.Roster), now)
			if err != nil {
				t.Fatal(err)
			}
			equalVector(t, signatoryOf(verifyBytes(s, network, unhex(t, c.Statement), c.Purpose, now)), c.Expect)
			var proof [][]byte
			if st, err := ParseStatement(unhex(t, c.Statement)); err == nil {
				proof = s.SignerProof(st.Signer, now)
			}
			equalVector(t, hexes(proof), c.SignerProof)
		})
	}
	for _, c := range f.Proofs {
		t.Run("proof/"+c.Name, func(t *testing.T) {
			var ds []domain.Domain
			if c.Domain != "" {
				d, _ := domain.New(c.Domain)
				ds = append(ds, d)
			}
			equalVector(t, signatoryOf(proofBytes(network, unhex(t, c.Statement), c.Purpose, unhexes(t, c.Proof), time.UnixMilli(c.Now), ds...)), c.Expect)
		})
	}
}

// Every case gives the code it was written for: the vectors check each of
// the statement's checks, which a missing check would fail.
func TestStatementCases(t *testing.T) {
	f := statementVectors(t)
	for _, c := range f.Verify {
		if c.Expect.Code != c.want {
			t.Errorf("verify %s: %s, want %s", c.Name, c.Expect.Code, c.want)
		}
	}
	for _, c := range f.Proofs {
		if c.Expect.Code != c.want {
			t.Errorf("proof %s: %s, want %s", c.Name, c.Expect.Code, c.want)
		}
	}
	seen := map[Code]bool{}
	for _, c := range f.Read {
		seen[c.Expect.Code] = true
	}
	for _, c := range f.Verify {
		seen[c.Expect.Code] = true
	}
	for _, c := range f.Proofs {
		seen[c.Expect.Code] = true
	}
	for _, code := range []Code{CodeSize, CodeVersion, CodePurpose, CodeData, CodeSignerKey, CodeSignature, CodeProof, CodeConflict, CodeNotSigner} {
		if !seen[code] {
			t.Errorf("no case gives %s", code)
		}
	}
}

// Signing refuses what a statement may not hold.
func TestSignStatementBounds(t *testing.T) {
	k := device("phone-1")
	for _, c := range []struct {
		purpose string
		data    []byte
		code    Code
	}{
		{"", nil, CodePurpose},
		{strings.Repeat("a", MaxPurpose+1), nil, CodePurpose},
		{"Doc", nil, CodePurpose},
		{"doc", make([]byte, MaxStatementData+1), CodeData},
	} {
		if _, err := SignStatement(k.priv, [32]byte{}, c.purpose, c.data); codeOf(err) != c.code {
			t.Errorf("%q, %d bytes: %v, want %s", c.purpose, len(c.data), err, c.code)
		}
	}
	data := []byte{1, 2}
	st, err := SignStatement(k.priv, [32]byte{}, "doc", data)
	if err != nil {
		t.Fatal(err)
	}
	data[0] = 9
	if st.Data[0] != 1 {
		t.Fatal("the statement shares the caller's data")
	}
	if len(st.encoded()) > MaxStatementSize {
		t.Fatal("too long")
	}
}

// Encoding refuses a statement built or changed by hand whose purpose or
// data is out of bounds, before allocating it.
func TestStatementBytesBounds(t *testing.T) {
	st := mustStatement(t, device("phone-1"), [32]byte{}, "doc", []byte("v1"))
	for name, c := range map[string]struct {
		change func(*Statement)
		code   Code
	}{
		"purpose of 256 bytes":    {func(s *Statement) { s.Purpose = strings.Repeat("a", 256) }, CodePurpose},
		"purpose of 65 bytes":     {func(s *Statement) { s.Purpose = strings.Repeat("a", MaxPurpose+1) }, CodePurpose},
		"empty purpose":           {func(s *Statement) { s.Purpose = "" }, CodePurpose},
		"purpose outside its set": {func(s *Statement) { s.Purpose = "Doc" }, CodePurpose},
		"data of 1025 bytes":      {func(s *Statement) { s.Data = make([]byte, MaxStatementData+1) }, CodeData},
		"data of 1 MiB":           {func(s *Statement) { s.Data = make([]byte, 1<<20) }, CodeData},
	} {
		changed := st
		c.change(&changed)
		if b, err := changed.Bytes(); codeOf(err) != c.code || b != nil {
			t.Errorf("%s: %d bytes, %v", name, len(b), err)
		}
		if _, err := changed.ID(); codeOf(err) != c.code {
			t.Errorf("%s: id %v", name, err)
		}
	}
	built := Statement{Purpose: strings.Repeat("x", 300), Data: []byte{1}}
	if _, err := built.Bytes(); codeOf(err) != CodePurpose {
		t.Fatalf("built by hand: %v", err)
	}
	huge := Statement{Purpose: "doc", Data: make([]byte, 1<<20)}
	if allocs := testing.AllocsPerRun(10, func() { _, _ = huge.Bytes() }); allocs > 1 {
		t.Fatalf("refusing allocates %v times", allocs)
	}
}
