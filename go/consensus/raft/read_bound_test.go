package raft

import (
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/consensus"
)

// pair is two voters whose messages a test delivers.
type pair struct {
	t     *testing.T
	ps    map[uint64]*Plugin
	queue []sent
	// drop says which messages are lost.
	drop func(*pb.Message) bool
	// answered counts the reads answered on each member.
	answered map[uint64]int
	// delivered is the last entry each member delivered.
	delivered map[uint64]uint64
	hosts     map[uint64]*pairHost
}

type sent struct {
	from, to uint64
	msg      []byte
}

type pairHost struct {
	kernel
	n  *pair
	id uint64
}

func (h *pairHost) Send(to uint64, msg []byte) {
	h.n.queue = append(h.n.queue, sent{h.id, to, msg})
}
func (h *pairHost) ReadIndex([]byte, uint64) { h.n.answered[h.id]++ }
func (h *pairHost) Committed(ents []consensus.Entry) {
	h.n.delivered[h.id] = ents[len(ents)-1].Index
}

func newPair(t *testing.T) *pair {
	n := &pair{t: t, ps: map[uint64]*Plugin{}, drop: func(*pb.Message) bool { return false }, answered: map[uint64]int{},
		delivered: map[uint64]uint64{}, hosts: map[uint64]*pairHost{}}
	members := []consensus.Member{{ID: 1, Raft: 1, Role: consensus.Voter}, {ID: 2, Raft: 2, Role: consensus.Voter}}
	for _, id := range []uint64{1, 2} {
		h := &pairHost{kernel: kernel{t: t, fs: newMemFS()}, n: n, id: id}
		p := New(h, LAN)
		p.openFS = func(string) fsys { return h.fs }
		if err := p.Start(consensus.Start{Self: id, Epoch: consensus.Epoch{N: 1, Node: 1}, Members: members, Force: true}); err != nil {
			t.Fatal(err)
		}
		n.ps[id], n.hosts[id] = p, h
	}
	return n
}

func (n *pair) deliver() {
	for len(n.queue) > 0 {
		s := n.queue[0]
		n.queue = n.queue[1:]
		m := &pb.Message{}
		if proto.Unmarshal(s.msg[16:], m) != nil {
			n.t.Fatal("malformed message")
		}
		if !n.drop(m) {
			n.ps[s.to].Recv(s.from, s.msg)
		}
	}
}

// A leader whose heartbeat answers are lost while appends flow holds no
// more than maxReads unanswered reads, its own and those forwarded, and
// takes reads again once they are answered.
func TestALeaderHoldsBoundedReads(t *testing.T) {
	n := newPair(t)
	var ld, fl *Plugin
	for range 200 {
		n.ps[1].Tick()
		n.deliver()
		if n.ps[1].Status().Leads {
			ld, fl = n.ps[1], n.ps[2]
			break
		}
	}
	if ld == nil {
		t.Fatal("no leader")
	}
	if _, err := ld.Propose([]byte("e")); err != nil {
		t.Fatal(err)
	}
	n.deliver()
	n.drop = func(m *pb.Message) bool { return m.GetType() == pb.MsgHeartbeatResp }
	for i := range maxReads {
		if err := fl.ReadIndex(fmt.Appendf(nil, "f%d", i)); err != nil {
			t.Fatal(err)
		}
		n.deliver()
	}
	if err := ld.ReadIndex([]byte("l")); !errors.Is(err, consensus.ErrBusy) {
		t.Fatalf("a leader holding %d unanswered reads took another: %v", maxReads, err)
	}
	n.drop = func(*pb.Message) bool { return false }
	ld.Tick()
	n.deliver()
	if n.answered[2] != maxReads {
		t.Fatalf("%d of the follower's reads answered", n.answered[2])
	}
	if err := ld.ReadIndex([]byte("l")); err != nil {
		t.Fatalf("a leader whose reads were answered refused one: %v", err)
	}
}

// Reads replayed at a stale term, or with a context the leader holds
// already, take none of its budget: raft would drop the first unanswered
// and hold the second twice.
func TestReplayedReadsLeaveTheBudgetUsable(t *testing.T) {
	n := newPair(t)
	for range 200 {
		n.ps[1].Tick()
		n.deliver()
		if n.ps[1].Status().Leads {
			break
		}
	}
	if err := n.ps[1].Transfer(2); err != nil {
		t.Fatal(err)
	}
	n.deliver()
	ld := n.ps[2]
	term := ld.Status().Term
	if !ld.Status().Leads || term < 2 {
		t.Fatalf("no leader past the first term: leads %v at term %d", ld.Status().Leads, term)
	}
	if _, err := ld.Propose([]byte("e")); err != nil {
		t.Fatal(err)
	}
	n.deliver()
	n.drop = func(m *pb.Message) bool { return m.GetType() == pb.MsgHeartbeatResp }
	read := func(term uint64, ctx string) {
		body, err := proto.Marshal(&pb.Message{Type: pb.MsgReadIndex.Enum(), From: new(uint64(1)), To: new(uint64(2)), Term: new(term),
			Entries: []*pb.Entry{{Data: []byte(ctx)}}})
		if err != nil {
			t.Fatal(err)
		}
		ld.Recv(1, append(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, 1), 1), body...))
		n.deliver()
	}
	for i := range maxReads {
		read(term-1, fmt.Sprint("stale", i))
		read(0, "dup")
	}
	if err := ld.ReadIndex([]byte("l")); err != nil {
		t.Fatalf("replayed reads took the leader's budget: %v", err)
	}
	n.drop = func(*pb.Message) bool { return false }
	ld.Tick()
	n.deliver()
	if n.answered[1] != 1 || n.answered[2] != 1 {
		t.Fatalf("answered %d of the member's reads and %d of the leader's, want 1 and 1", n.answered[1], n.answered[2])
	}
}
