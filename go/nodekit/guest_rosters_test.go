package nodekit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	keywire "github.com/openvandra/keywire/go"
)

func TestGuestRosterDir(t *testing.T) {
	dir := t.TempDir()
	s := GuestRosterDir(dir)
	a, b := keywire.NetworkID{1}, keywire.NetworkID{2}
	if ids, err := s.Networks(); err != nil || len(ids) != 0 {
		t.Fatalf("an empty directory: %v %v", ids, err)
	}
	// A Network the store does not hold fails to load: a tracked
	// Network's lost file fails closed.
	if _, err := s.Load(a); !errors.Is(err, keywire.ErrGuestRosterMissing) {
		t.Fatalf("an absent Network: %v", err)
	}
	record := bytes.Repeat([]byte{7}, 142)
	if err := s.Save(a, [][]byte{record}); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(b, nil); err != nil {
		t.Fatal(err)
	}
	// A restart lists what was saved.
	s = GuestRosterDir(dir)
	ids, err := s.Networks()
	if err != nil || !slices.Equal(ids, []keywire.NetworkID{a, b}) {
		t.Fatalf("listed %v %v", ids, err)
	}
	if records, err := s.Load(a); err != nil || len(records) != 1 || !bytes.Equal(records[0], record) {
		t.Fatalf("loaded %v %v", records, err)
	}
	if records, err := s.Load(b); err != nil || records == nil || len(records) != 0 {
		t.Fatalf("a Network saved with none: %v %v", records, err)
	}
	if err := s.Delete(a); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(a); err != nil {
		t.Fatalf("deleting an absent Network: %v", err)
	}
	if ids, _ := s.Networks(); !slices.Equal(ids, []keywire.NetworkID{b}) {
		t.Fatalf("after Delete: %v", ids)
	}
	if _, err := s.Load(a); !errors.Is(err, keywire.ErrGuestRosterMissing) {
		t.Fatalf("a deleted Network loaded: %v", err)
	}
	// A leftover of an interrupted Save is skipped.
	name := strings.Repeat("03", 32) + ".json"
	if err := os.WriteFile(filepath.Join(dir, name+".123456"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ids, err := s.Networks(); err != nil || len(ids) != 1 {
		t.Fatalf("a leftover: %v %v", ids, err)
	}
	// Any other entry is refused.
	for _, stray := range []string{"notes.txt", strings.Repeat("0A", 32) + ".json", strings.Repeat("04", 31) + ".json"} {
		path := filepath.Join(dir, stray)
		if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Networks(); err == nil {
			t.Fatalf("a stray %s was taken", stray)
		}
		_ = os.Remove(path)
	}
	if _, err := GuestRosterDir(filepath.Join(dir, "missing")).Networks(); err == nil {
		t.Fatal("a missing directory was taken")
	}
}

func TestGuestRosterDirRefusesBadFiles(t *testing.T) {
	dir := t.TempDir()
	s := GuestRosterDir(dir)
	id := keywire.NetworkID{5}
	path := filepath.Join(dir, "05"+strings.Repeat("00", 31)+".json")
	for _, body := range []string{`{"version":2,"records":[]}`, `{"version":1}`, `{"version":1,"records":[],"x":1}`, ` {"version":1,"records":[]}`} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Load(id); err == nil {
			t.Fatalf("%s was taken", body)
		}
	}
	// An oversized file is refused with bounded allocation.
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(1 << 30); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := s.Load(id); err == nil {
		t.Fatal("an oversized file was taken")
	}
	runtime.ReadMemStats(&after)
	if after.TotalAlloc-before.TotalAlloc > 8*maxRosterFile {
		t.Fatalf("refusing an oversized file allocated %d bytes", after.TotalAlloc-before.TotalAlloc)
	}
}
