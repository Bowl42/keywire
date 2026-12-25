package raft

import (
	"encoding/binary"
	"testing"

	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/consensus"
)

// installHost is a learner's kernel whose disk, when crash is set, fails
// as soon as it has installed a snapshot: before the log records it.
type installHost struct {
	kernel
	crash bool
	count int
}

func (h *installHost) Install(ref consensus.SnapshotRef) error {
	h.count++
	h.applied = ref.Index
	if h.crash {
		h.fs.crash()
	}
	return nil
}

// A crash between the kernel installing a snapshot and the log recording
// it leaves the kernel applied past the log's commit: the learner starts
// again from what it applied, takes the snapshot when it is sent again,
// and records it this time.
func TestCrashBetweenInstallAndItsLogRecord(t *testing.T) {
	fs := newMemFS()
	h := &installHost{kernel: kernel{t: t, fs: fs}, crash: true}
	ep := consensus.Epoch{N: 1, Node: 1}
	start := func(force bool) {
		t.Helper()
		h.p = New(h, LAN)
		h.p.openFS = func(string) fsys { return fs }
		if err := h.p.Start(consensus.Start{Self: 2, Epoch: ep, Members: walMembers, Applied: h.applied, Force: force}); err != nil {
			t.Fatal(err)
		}
	}
	ref := consensus.SnapshotRef{Epoch: ep, Index: 50, Term: 2, Members: walMembers}
	m := &pb.Message{Type: pb.MsgSnap.Enum(), From: new(uint64(1)), To: new(uint64(2)), Term: new(uint64(2)),
		Snapshot: &pb.Snapshot{Data: consensus.MarshalRef(ref), Metadata: &pb.SnapshotMetadata{Index: new(uint64(50)), Term: new(uint64(2)),
			ConfState: &pb.ConfState{Voters: []uint64{1}, Learners: []uint64{2}}}}}
	b, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	msg := append(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, ep.N), ep.Node), b...)

	start(true)
	h.p.Recv(1, msg)
	if h.count != 1 || h.p.running() || !h.failed {
		t.Fatalf("installed %d times, running %v, failed %v: the crash did not come between install and the log", h.count, h.p.running(), h.failed)
	}
	fs.reopen()
	h.crash = false
	start(false)
	if hs, _, _ := h.p.st.InitialState(); hs.GetCommit() >= 50 {
		t.Fatalf("the log recorded a snapshot the crash lost: %v", hs)
	}
	h.p.Recv(1, msg)
	if h.count != 2 {
		t.Fatalf("the snapshot sent again was not installed (%d)", h.count)
	}
	h.p.Stop()
	start(false)
	hs, _, _ := h.p.st.InitialState()
	if first, _ := h.p.st.FirstIndex(); hs.GetCommit() < 50 || first != 51 {
		t.Fatalf("after the second install the log holds commit %d, first index %d", hs.GetCommit(), first)
	}
}
