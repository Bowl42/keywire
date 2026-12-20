package raft

import "testing"

// On a file system that renames and removes no open file, as Windows
// does, the log formats, compacts and restarts.
func TestTheLogRenamesNoOpenFile(t *testing.T) {
	fs := newMemFS()
	fs.shared = true
	k := &kernel{t: t, fs: fs}
	if err := k.start(true); err != nil {
		t.Fatalf("format: %v", err)
	}
	k.run(25)
	if k.failed || k.applied < 25 {
		t.Fatalf("compacting: failed %v, applied %d", k.failed, k.applied)
	}
	k.p.Stop()
	if err := k.start(false); err != nil {
		t.Fatalf("restart: %v", err)
	}
	t.Cleanup(k.p.Stop)
	k.run(15)
	if k.failed || k.applied < 40 {
		t.Fatalf("compacting after a restart: failed %v, applied %d", k.failed, k.applied)
	}
}
