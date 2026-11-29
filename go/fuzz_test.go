package keywire

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/Bowl42/keywire/go/internal/wirepb"
)

// A pairing request readPairRequest takes is the one marshalPairRequest
// writes for what it read, but for fields it does not know.
func FuzzReadPairRequest(f *testing.F) {
	for _, req := range []PairRequest{
		{Kind: PairDevice, Name: "Phone", Data: []byte("open sesame")},
		{Kind: PairNode, Name: "Studio Mac", SigningKey: testSigner.Public()},
		{Kind: PairNode, Name: "Studio Mac", SigningKey: testSigner.Public(), Data: []byte{0, 1, 2}},
	} {
		b, err := marshalPairRequest(req)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		req, err := readPairRequest(b)
		if err != nil {
			return
		}
		again, err := marshalPairRequest(req)
		if err != nil {
			t.Fatalf("%x read as %+v, which does not write: %v", b, req, err)
		}
		var w wirepb.PairRequest
		_ = proto.Unmarshal(b, &w)
		if len(w.ProtoReflect().GetUnknown()) == 0 && !bytes.Equal(again, b) {
			t.Fatalf("%x written again as %x", b, again)
		}
	})
}

// Roster sync frames from a peer are read within their bounds, whatever
// the bytes.
func FuzzReadRosterFrames(f *testing.F) {
	var b bytes.Buffer
	_ = writeRosterFrame(&b, &wirepb.RosterSummary{})
	_ = writeRosterRecords(&b, [][]byte{{1, 2, 3}})
	f.Add(b.Bytes())
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		r := bytes.NewReader(b)
		_, _ = readRosterSummary(r)
		for range 4 {
			if _, err := readRosterRecords(r); err != nil {
				return
			}
		}
	})
}

// A relay takes a Network from a dial's path, which HTTP starts with "/",
// only as its last segment in lowercase hex, and that is the Network a
// device names there.
func FuzzRelayURLNetwork(f *testing.F) {
	f.Add("/" + strings.Repeat("ab", 32))
	f.Add("/relay/" + strings.Repeat("AB", 32))
	f.Fuzz(func(t *testing.T, p string) {
		network, ok := relayURLNetwork(p)
		if !strings.HasPrefix(p, "/") || !ok {
			return
		}
		if !strings.HasSuffix(p, "/"+hex.EncodeToString(network[:])) {
			t.Fatalf("%q read as %x", p, network)
		}
		named, err := relayNetworkURL("wss://relay.example/", network)
		if got, ok := relayURLNetwork(named); err != nil || !ok || got != network {
			t.Fatalf("%x named as %q, read as %x", network, named, got)
		}
	})
}
