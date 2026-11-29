package nodekit

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// fuzzFile is one of the files nodekit keeps: loading bytes from in, and if
// it takes them, saving what it read to out.
type fuzzFile struct {
	name      string
	roundTrip func(in, out string) (bool, error)
}

var fuzzFiles = []fuzzFile{
	{"identity", func(in, out string) (bool, error) {
		id, ok, err := IdentityFile(in).Load()
		if err != nil || !ok {
			return false, nil
		}
		return true, IdentityFile(out).Save(id)
	}},
	{"roster", func(in, out string) (bool, error) {
		records, err := RosterFile(in).Load()
		if err != nil || records == nil {
			return false, nil
		}
		return true, RosterFile(out).Save(records)
	}},
	{"relays", func(in, out string) (bool, error) {
		urls, err := RelayFile(in).Load()
		if err != nil || urls == nil {
			return false, nil
		}
		return true, RelayFile(out).Save(urls)
	}},
}

// A file nodekit takes is the one it writes for what it read.
func FuzzFiles(f *testing.F) {
	f.Add(uint8(0), []byte(`{"version":1,"noise":"`+hex64('a')+`","signing":"`+hex64('b')+`","network":"`+hex64('c')+`"}`))
	f.Add(uint8(1), []byte(`{"version":1,"records":["AQID"]}`))
	f.Add(uint8(2), []byte(`{"version":1,"urls":["wss://relay.example/"]}`))
	f.Fuzz(func(t *testing.T, which uint8, b []byte) {
		file := fuzzFiles[int(which)%len(fuzzFiles)]
		dir := t.TempDir()
		in, out := filepath.Join(dir, "in"), filepath.Join(dir, "out")
		if err := os.WriteFile(in, b, 0o600); err != nil {
			t.Fatal(err)
		}
		ok, err := file.roundTrip(in, out)
		if !ok {
			return
		}
		if err != nil {
			t.Fatalf("%s %q read but not written: %v", file.name, b, err)
		}
		if again, _ := os.ReadFile(out); !bytes.Equal(again, b) {
			t.Fatalf("%s %q written again as %q", file.name, b, again)
		}
	})
}

func hex64(c byte) string { return string(bytes.Repeat([]byte{c}, 64)) }
