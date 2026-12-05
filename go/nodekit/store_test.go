package nodekit

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestIdentityFileKeepsTheIdentityInOneForm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.json")
	store := IdentityFile(path)
	if _, ok, err := store.Load(); ok || err != nil {
		t.Fatalf("missing file: %v %v", ok, err)
	}
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(id); err != nil {
		t.Fatal(err)
	}
	got, ok, err := store.Load()
	if err != nil || !ok || got != id {
		t.Fatalf("loaded %+v %v %v", got, ok, err)
	}
	if !got.Genesis() {
		t.Fatal("a new identity's Network is not its own")
	}
	// Windows has no POSIX modes: Go reports 0666 for any file it can write.
	if st, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("permissions: %v %v", st, err)
	}
	written, _ := os.ReadFile(path)
	at := bytes.Index(written, []byte(`"noise":"`)) + len(`"noise":"`)
	upper := append(bytes.Clone(written[:at]), bytes.ToUpper(written[at:at+64])...)
	upper = append(upper, written[at+64:]...)
	for name, b := range map[string][]byte{
		"newline":       append(bytes.Clone(written), '\n'),
		"unknown field": append(bytes.TrimSuffix(written, []byte("}")), []byte(`,"x":1}`)...),
		"null":          []byte("null"),
		"version":       bytes.Replace(written, []byte(`"version":1`), []byte(`"version":2`), 1),
		"upper hex":     upper,
		"short key":     bytes.Replace(written, []byte(`"network":"`), []byte(`"network":"00`), 1),
		"not JSON":      []byte("x"),
	} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.Load(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRosterFileKeepsRecordsInOneForm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "roster.json")
	store := RosterFile(path)
	if records, err := store.Load(); records != nil || err != nil {
		t.Fatalf("missing file: %v %v", records, err)
	}
	if err := store.Save(nil); err != nil {
		t.Fatal(err)
	}
	if records, err := store.Load(); len(records) != 0 || err != nil {
		t.Fatalf("empty: %v %v", records, err)
	}
	want := [][]byte{{1, 2, 3}, {4}}
	if err := store.Save(want); err != nil {
		t.Fatal(err)
	}
	got, err := store.Load()
	if err != nil || len(got) != 2 || !bytes.Equal(got[0], want[0]) || !bytes.Equal(got[1], want[1]) {
		t.Fatalf("loaded %v %v", got, err)
	}
	written, _ := os.ReadFile(path)
	for name, b := range map[string][]byte{
		"spaced":    bytes.Replace(written, []byte(`,"records"`), []byte(`, "records"`), 1),
		"no list":   []byte(`{"version":1,"records":null}`),
		"too large": bytes.Repeat([]byte(" "), maxRosterFile+1),
	} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Load(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRelaysKeepsOnlyListsKeywireTakes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relays.json")
	r, err := OpenRelays(RelayFile(path))
	if err != nil || len(r.URLs()) != 0 {
		t.Fatalf("new list: %v %v", r, err)
	}
	var told [][]string
	r.Changed = func(urls []string) { told = append(told, urls) }
	list := []string{"wss://relay.example/", "wss://other.example", "wss://third.example", "wss://fourth.example", "wss://fifth.example"}
	if err := r.Set(list); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]string{
		make([]string, 257),
		{"wss://a.example", "wss://a.example"},
		{"https://a.example"},
		{"wss://A.example"},
	} {
		if err := r.Set(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	again, err := OpenRelays(RelayFile(path))
	if err != nil || strings.Join(again.URLs(), " ") != strings.Join(list, " ") {
		t.Fatalf("reopened %v %v", again.URLs(), err)
	}
	if len(told) != 1 || strings.Join(told[0], " ") != strings.Join(list, " ") {
		t.Fatalf("told %v", told)
	}
	for _, b := range []string{`{"version":1,"urls":["wss://a.example","wss://a.example"]}`, `{"version":1,"urls":null}`, `{"version":1}`} {
		if err := os.WriteFile(path, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenRelays(RelayFile(path)); err == nil {
			t.Fatalf("%s opened", b)
		}
	}
}
