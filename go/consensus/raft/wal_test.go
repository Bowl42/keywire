package raft

import (
	"fmt"
	"testing"

	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/consensus"
)

// kernel is a host that applies entries, compacts every 10 and checks
// that nothing reaches it, or a peer, before the log holds it.
type kernel struct {
	t       *testing.T
	fs      *memFS
	p       *Plugin
	applied uint64
	// term is the highest term of an entry applied.
	term  uint64
	early bool
	// confAt is where the leader appended the membership change.
	confAt uint64
	// failed is set when the plugin reports its log failed.
	failed bool
	// installed are the snapshots installed.
	installed []consensus.SnapshotRef
}

// Send checks that the entries a message carries are durable.
func (k *kernel) Send(_ uint64, msg []byte) {
	m := &pb.Message{}
	if proto.Unmarshal(msg[16:], m) != nil {
		k.t.Fatal("malformed message")
	}
	if n := len(m.GetEntries()); n > 0 {
		last, _ := k.fs.durableLast()
		k.early = k.early || m.GetEntries()[n-1].GetIndex() > last
	}
}

func (k *kernel) Committed(ents []consensus.Entry) {
	if last, commit := k.fs.durableLast(); ents[len(ents)-1].Index > min(last, commit) {
		k.early = true
	}
	for _, e := range ents {
		if e.Index <= k.applied {
			continue
		}
		if e.Index != k.applied+1 {
			k.t.Fatalf("entry %d delivered after %d", e.Index, k.applied)
		}
		k.applied, k.term = e.Index, max(k.term, e.Term)
		if k.applied%10 == 0 {
			_ = k.p.Compact(consensus.SnapshotRef{Index: k.applied})
		}
	}
}

func (k *kernel) Fetch(uint64, consensus.SnapshotRef) error { return nil }
func (k *kernel) Install(ref consensus.SnapshotRef) error {
	k.installed = append(k.installed, ref)
	return nil
}
func (k *kernel) ReadIndex([]byte, uint64)          {}
func (k *kernel) Status(consensus.Status)           {}
func (k *kernel) Failed(error)                      { k.failed = true }
func (k *kernel) Leads(uint64, uint64, uint64) bool { return false }

// A voter and a learner that never answers, so the voter sends.
var walMembers = []consensus.Member{{ID: 1, Raft: 1, Role: consensus.Voter}, {ID: 2, Raft: 2, Role: consensus.Learner}}

func (k *kernel) start(force bool) error {
	k.p = New(k, LAN)
	k.p.openFS = func(string) fsys { return k.fs }
	return k.p.Start(consensus.Start{Self: 1, Epoch: consensus.Epoch{N: 1, Node: 1}, Members: walMembers,
		Snapshot: consensus.SnapshotRef{Index: k.applied}, Applied: k.applied, Force: force})
}

// lead ticks until the voter leads, or its log fails.
func (k *kernel) lead() bool {
	for range 100 {
		if !k.p.running() {
			return false
		}
		if k.p.Status().Leads {
			return true
		}
		k.p.Tick()
	}
	k.t.Fatal("no leader")
	return false
}

// run proposes n entries, stopping when the log fails.
func (k *kernel) run(n int) {
	if !k.lead() {
		return
	}
	for i := range n {
		if i == 5 && k.confAt == 0 {
			if k.p.Change([]consensus.Change{{Node: 3, Raft: 3, Role: consensus.Learner}}) != nil || !k.p.running() {
				return
			}
			k.confAt = k.p.appended.Index
		}
		if _, err := k.p.Propose(fmt.Appendf(nil, "e%d", i)); err != nil {
			return
		}
	}
}

// A crash at any sync, losing or tearing what was not synced, and with
// creations durable or not, restarts with every entry the kernel applied
// and its term, and goes on without reusing an index. Nothing was sent
// or applied before it was durable.
func TestCrashAtEverySyncKeepsWhatWasApplied(t *testing.T) {
	for _, mode := range []struct {
		name          string
		tear, durable bool
	}{{"lost", false, false}, {"torn", true, false}, {"torn, creation durable", true, true}} {
		for at := 1; at < 1000; at++ {
			fs := newMemFS()
			fs.tear, fs.createDurable, fs.crashAt = mode.tear, mode.durable, at
			k := &kernel{t: t, fs: fs}
			if err := k.start(true); err != nil {
				// Crashed while formatting: nothing was formed, and the
				// kernel forms again.
				fs.reopen()
				if err := k.start(true); err != nil || !k.lead() {
					t.Fatalf("%s at %d: restart after a crash while formatting: %v", mode.name, at, err)
				}
				continue
			}
			k.run(35)
			if k.early {
				t.Fatalf("%s at %d: sent or applied before it was durable", mode.name, at)
			}
			if fs.crashed && !k.failed {
				t.Fatalf("%s at %d: the log failed and the kernel was not told", mode.name, at)
			}
			if !fs.crashed {
				if at < 50 {
					t.Fatalf("%s: only %d syncs", mode.name, at)
				}
				break
			}
			fs.reopen()
			before := k.applied
			if err := k.start(false); err != nil {
				t.Fatalf("%s at %d: restart: %v", mode.name, at, err)
			}
			hs, _, _ := k.p.st.InitialState()
			if hs.GetTerm() < k.term || hs.GetCommit() < before {
				t.Fatalf("%s at %d: hard state %v behind what was applied (term %d, index %d)", mode.name, at, hs, k.term, before)
			}
			if last, _ := k.p.st.LastIndex(); last < before {
				t.Fatalf("%s at %d: log ends at %d, the kernel applied %d", mode.name, at, last, before)
			}
			k.run(3)
			if k.applied < before+3 {
				t.Fatalf("%s at %d: after restart applied %d, want %d", mode.name, at, k.applied, before+3)
			}
			// A clean restart reads what the repaired log holds now.
			k.p.Stop()
			if err := k.start(false); err != nil {
				t.Fatalf("%s at %d: second restart: %v", mode.name, at, err)
			}
			if has3 := len(k.p.Members()) == 3; k.confAt > 0 && (k.applied >= k.confAt) != has3 {
				t.Fatalf("%s at %d: change at %d, applied %d, members %v", mode.name, at, k.confAt, k.applied, k.p.Members())
			}
			if last, _ := k.p.st.LastIndex(); last < k.applied {
				t.Fatalf("%s at %d: what was written after the repair is lost: log ends at %d, applied %d", mode.name, at, last, k.applied)
			}
		}
	}
}
