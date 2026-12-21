package group

import (
	"fmt"
	"testing"
)

// After a restart, snapshots written while compacting to them kept
// failing, before it or after, never evict the one the log names,
// whatever their digests.
func TestTheSnapshotTheLogNamesSurvivesARestart(t *testing.T) {
	dir := t.TempDir()
	s, err := openSnapshots(dir)
	if err != nil {
		t.Fatal(err)
	}
	var named [32]byte
	for i := range 2 {
		if named, err = s.put(fmt.Appendf(nil, "state %d", i)); err != nil {
			t.Fatal(err)
		}
		s.named(named)
	}
	for i := range 3 {
		if _, err := s.put(fmt.Appendf(nil, "failed %d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if s, err = openSnapshots(dir); err != nil {
		t.Fatal(err)
	}
	for i := range 10 {
		if _, err := s.put(fmt.Appendf(nil, "unnamed %d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := s.get(named); !ok {
		t.Fatal("the snapshot the log names was evicted")
	}
	s.settle(named)
	if len(s.own) > maxOwn {
		t.Fatalf("%d snapshots kept", len(s.own))
	}
}
