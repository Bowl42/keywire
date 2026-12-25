package roster

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

var update = flag.Bool("update", false, "regenerate shared roster vectors")

const vectorDir = "../../../testdata/vectors/roster"

type vectorKey struct {
	Name  string `json:"name"`
	Seed  string `json:"seed"`
	Pub   string `json:"pub"`
	Noise string `json:"noise"`
}

func namedKeys(keys ...identity) []vectorKey {
	out := make([]vectorKey, 0, len(keys))
	for _, k := range keys {
		out = append(out, vectorKey{k.name, hx(k.seed[:]), hx(k.pub[:]), hx(k.noise[:])})
	}
	return out
}

func writeVector(t *testing.T, name string, value any) {
	t.Helper()
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vectorDir, name+".json"), append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readVector(t *testing.T, name string, value any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vectorDir, name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, value); err != nil {
		t.Fatal(err)
	}
}

func equalVector(t *testing.T, got, want any) {
	t.Helper()
	if reflect.DeepEqual(got, want) {
		return
	}
	a, _ := json.MarshalIndent(got, "", "  ")
	b, _ := json.MarshalIndent(want, "", "  ")
	t.Fatalf("got %s\nwant %s", a, b)
}

func TestVectors(t *testing.T) {
	if *update {
		writeVector(t, "network_id", networkVectors())
		writeVector(t, "envelopes", envelopeVectors(t))
		writeVector(t, "merge", mergeVectors(t))
		writeVector(t, "services", serviceMergeVectors(t))
		writeVector(t, "room", roomVectors(t))
		writeVector(t, "credentials", credentialVectors(t))
		writeFuzzSeeds(t)
	}
	t.Run("network_id", testNetworkVectors)
	t.Run("envelopes", testEnvelopeVectors)
	t.Run("merge", func(t *testing.T) { testMergeVectors(t, "merge", 20) })
	t.Run("services", func(t *testing.T) { testMergeVectors(t, "services", 14) })
	t.Run("room", testRoomVectors)
	t.Run("credentials", testCredentialVectors)
}

type networkCase struct {
	Name       string `json:"name"`
	GenesisPub string `json:"genesis_pub"`
	NetworkID  string `json:"network_id"`
}

type networkFile struct {
	Keys  []vectorKey   `json:"keys"`
	Cases []networkCase `json:"cases"`
}

func networkVectors() networkFile {
	f := networkFile{}
	for _, name := range []string{"node-a", "node-b", "node-c"} {
		k := device(name)
		n := NetworkID(k.pub)
		f.Keys = append(f.Keys, namedKeys(k)...)
		f.Cases = append(f.Cases, networkCase{name, hx(k.pub[:]), hx(n[:])})
	}
	return f
}

func testNetworkVectors(t *testing.T) {
	var f networkFile
	readVector(t, "network_id", &f)
	if len(f.Cases) < 3 {
		t.Fatal("missing network cases")
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			n := NetworkID([32]byte(unhex(t, c.GenesisPub)))
			equalVector(t, hx(n[:]), c.NetworkID)
		})
	}
}
