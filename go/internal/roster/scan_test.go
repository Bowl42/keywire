package roster

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"google.golang.org/protobuf/proto"
)

func writeFuzzSeeds(t *testing.T) {
	t.Helper()
	for _, kind := range []int{1, 2, 3, 4, 5, 6, 7, 8} {
		p := payloadKind(kind)
		writeFuzzSeed(t, p.Kind.String(), encoded(p))
	}
	writeFuzzSeed(t, "non-minimal", []byte{0x08, 0x81, 0x00})
	writeFuzzSeed(t, "truncated", []byte{0x32, 0xff})
	for name, b := range retireSeeds() {
		writeFuzzSeed(t, name, b)
	}
}

func writeFuzzSeed(t *testing.T, name string, payload []byte) {
	t.Helper()
	seed := "go test fuzz v1\n[]byte(" + strconv.QuoteToASCII(string(payload)) + ")\n"
	if err := os.WriteFile(filepath.Join("testdata/fuzz/FuzzScan", name), []byte(seed), 0o644); err != nil {
		t.Fatal(err)
	}
}

// retireSeeds are genesis-retire payloads at and past the bounds of their
// pins: the most, one too many, out of order, repeated and of a wrong
// length.
func retireSeeds() map[string][]byte {
	pins := func(n int) [][]byte {
		out := make([][]byte, n)
		for i := range out {
			out[i] = bytes.Repeat([]byte{byte(i + 1)}, 32)
		}
		return out
	}
	with := func(pins [][]byte) []byte {
		p := payloadKind(7)
		p.PinnedOwnerAdds = pins
		return encoded(p)
	}
	return map[string][]byte{
		"retire-most-pins":      with(pins(MaxPins)),
		"retire-too-many-pins":  with(pins(MaxPins + 1)),
		"retire-pins-reversed":  with([][]byte{pins(2)[1], pins(2)[0]}),
		"retire-pin-repeated":   with([][]byte{pins(1)[0], pins(1)[0]}),
		"retire-pin-short":      with([][]byte{pins(1)[0][:31]}),
		"retire-pins-on-member": append(append(encoded(payloadKind(1)), 0x62, 32), pins(1)[0]...),
	}
}

func FuzzScan(f *testing.F) {
	for _, kind := range []int{1, 2, 3, 4, 5, 6, 7, 8} {
		f.Add(encoded(payloadKind(kind)))
	}
	f.Add([]byte{0x08, 0x81, 0x00})
	f.Add([]byte{0x32, 0xff})
	for _, b := range retireSeeds() {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := scan(b)
		if err != nil {
			return
		}
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(p)
		if err != nil || !bytes.Equal(encoded, b) {
			t.Fatalf("canonical round trip: %x -> %x (%v)", b, encoded, err)
		}
	})
}

func TestSign(t *testing.T) {
	a := device("node-a")
	network := NetworkID(a.pub)
	for _, kind := range []int{1, 2, 3, 4, 5, 6, 7, 8} {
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
	p.ProtoReflect().SetUnknown([]byte{0x78, 1})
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
