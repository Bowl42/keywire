package roster

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/Bowl42/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

func writeFuzzSeeds(t *testing.T) {
	t.Helper()
	for _, kind := range []int{1, 2, 3, 4, 5, 6} {
		p := payloadKind(kind)
		writeFuzzSeed(t, p.Kind.String(), encoded(p))
	}
	writeFuzzSeed(t, "non-minimal", []byte{0x08, 0x81, 0x00})
	writeFuzzSeed(t, "truncated", []byte{0x32, 0xff})
}

func writeFuzzSeed(t *testing.T, name string, payload []byte) {
	t.Helper()
	seed := "go test fuzz v1\n[]byte(" + strconv.QuoteToASCII(string(payload)) + ")\n"
	if err := os.WriteFile(filepath.Join("testdata/fuzz/FuzzScan", name), []byte(seed), 0o644); err != nil {
		t.Fatal(err)
	}
}

func FuzzScan(f *testing.F) {
	for _, kind := range []int{1, 2, 3, 4, 5, 6} {
		f.Add(encoded(payloadKind(kind)))
	}
	a := device("node-a")
	pin := make([]byte, 32)
	pin[0] = 1
	f.Add(encoded(&wirepb.RecordPayload{
		Kind:              retireKind,
		Seq:               testSeq(1),
		SubjectSigningKey: a.pub[:],
		AcceptedOwnerAdds: [][]byte{pin},
	}))
	f.Add([]byte{0x08, 0x81, 0x00})
	f.Add([]byte{0x32, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, ver := range []byte{Version, Version2} {
			p, err := scan(b, ver)
			if err != nil {
				continue
			}
			encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(p)
			if err != nil || !bytes.Equal(encoded, b) {
				t.Fatalf("canonical round trip (v%d): %x -> %x (%v)", ver, b, encoded, err)
			}
		}
	})
}

func TestSign(t *testing.T) {
	a := device("node-a")
	network := NetworkID(a.pub)
	for _, kind := range []int{1, 2, 3, 4, 5, 6} {
		p := payloadKind(kind)
		b := signed(t, a, network, p)
		r, err := parse(b, network)
		if err != nil || !proto.Equal(r.p, p) {
			t.Fatalf("round trip: %v", err)
		}
	}
	p := payload(memberKind, 1, device("phone-1"))
	p.Name = ""
	if _, err := Sign(a.priv, network, p); codeOf(err) != CodeFieldMissing {
		t.Fatalf("empty name: %v", err)
	}
	p = payload(nodeKind, 1, a)
	p.ProtoReflect().SetUnknown([]byte{0x60, 1})
	if _, err := Sign(a.priv, network, p); codeOf(err) != CodeFieldUnknown {
		t.Fatalf("unknown field: %v", err)
	}
	p = payload(nodeKind, 1, a)
	p.Name = string([]byte{0xff})
	if _, err := Sign(a.priv, network, p); codeOf(err) != CodeName {
		t.Fatalf("UTF-8: %v", err)
	}
	p = payload(nodeKind, 1, a)
	p.Name = string(bytes.Repeat([]byte{'a'}, MaxPayloadSize))
	if _, err := Sign(a.priv, network, p); codeOf(err) != CodeSize {
		t.Fatalf("oversized payload: %v", err)
	}
	if _, err := Sign(nil, network, payload(nodeKind, 1, a)); codeOf(err) != CodeSignerKey {
		t.Fatalf("private key: %v", err)
	}
	if NextSeq(42, 40) != 43 || NextSeq(42, 80) != 80 {
		t.Fatal("sequence")
	}
}
