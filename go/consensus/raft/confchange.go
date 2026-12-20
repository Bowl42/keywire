package raft

import (
	"encoding/binary"
	"errors"
	"math"
	"slices"

	etcdraft "go.etcd.io/raft/v3"
	pb "go.etcd.io/raft/v3/raftpb"

	"github.com/Bowl42/keywire/go/consensus"
)

// Change proposes cs as one configuration change; each change's role
// and Node travel in the context so every member knows which voter is
// the witness, and which Node each raft id is. A member keeps its raft
// id; a Node joining is added under the one its join drew, which the
// change names: ErrNoRaftID if it does not, ErrRaftIDBound if another
// member holds it. A member that votes for nothing may be staged again
// under a new one in a change that also removes it. Raft enters a joint
// configuration when more than one voter changes, and leaves it by
// itself.
func (p *Plugin) Change(cs []consensus.Change) error {
	if !p.running() {
		return consensus.ErrStopped
	}
	if p.rn.BasicStatus().RaftState != etcdraft.StateLeader {
		return consensus.ErrNotLeader
	}
	if p.pendingConf.Index > p.st.confIndex && p.holds(p.pendingConf) || p.joint() {
		return consensus.ErrBusy
	}
	cc := &pb.ConfChangeV2{}
	for _, c := range cs {
		typ := pb.ConfChangeAddNode
		switch {
		case c.Remove:
			typ = pb.ConfChangeRemoveNode
		case !c.Role.Votes():
			typ = pb.ConfChangeAddLearnerNode
		}
		id, ok := p.raftID(c.Node)
		switch {
		case ok && !c.Remove && c.Raft != 0 && c.Raft != id:
			// A Node staged again under the raft id its new join drew:
			// its old one, voting for nothing, leaves in this change.
			again := slices.ContainsFunc(cs, func(x consensus.Change) bool { return x.Node == c.Node && x.Remove })
			if _, bound := p.st.nodes[c.Raft]; bound || !again || p.st.roles[id].Votes() || !consensus.ValidRaftID(c.Raft) {
				return consensus.ErrRaftIDBound
			}
			id = c.Raft
		case !ok:
			if !consensus.ValidRaftID(c.Raft) {
				return consensus.ErrNoRaftID
			}
			// Raft would take the change as one to that member, and the
			// context would bind its raft id to this Node.
			if _, bound := p.st.nodes[c.Raft]; bound {
				return consensus.ErrRaftIDBound
			}
			id = c.Raft
		}
		cc.Changes = append(cc.Changes, &pb.ConfChangeSingle{Type: typ.Enum(), NodeId: new(id)})
		cc.Context = binary.BigEndian.AppendUint64(append(cc.Context, byte(c.Role)), c.Node)
	}
	if err := p.rn.ProposeConfChange(cc); err != nil {
		return p.dropped(err)
	}
	p.process()
	if !p.running() {
		return consensus.ErrStopped
	}
	// Raft appends an empty entry in place of a change it will not take
	// now, one still pending before this leader was elected.
	// On a sole voter a joint change commits within process, and raft
	// appends the entry leaving it at once: appended is then that entry,
	// a configuration change too and later than this one, so pendingConf
	// still covers this change.
	at := p.appended
	switch ents, err := p.st.Entries(at.Index, at.Index+1, math.MaxUint64); {
	case err == nil && len(ents) == 1 && ents[0].GetType() == pb.EntryConfChangeV2:
	case errors.Is(err, etcdraft.ErrCompacted) && p.st.confIndex >= at.Index:
		// A sole voter committed and applied it at once, and the kernel
		// compacted past it.
	default:
		return consensus.ErrBusy
	}
	p.pendingConf = at
	return nil
}

// holds reports whether the log still holds the change this leader
// appended at at: another leader may have overwritten it.
func (p *Plugin) holds(at consensus.Proposed) bool {
	t, err := p.st.Term(at.Index)
	return err != nil || t == at.Term
}

// joint reports a configuration raft has not left yet.
func (p *Plugin) joint() bool {
	return len(p.st.conf.GetVotersOutgoing()) > 0
}

// errChangeContext is a configuration change that does not name the role
// and Node of each member it adds.
var errChangeContext = errors.New("raft: a configuration change without its members' roles and Nodes")

// named reports whether cc's context names the role and Node of each
// member it adds, as Change writes it.
func named(cc *pb.ConfChangeV2) bool {
	ctx := cc.GetContext()
	if len(ctx) != 9*len(cc.GetChanges()) {
		return false
	}
	for i, c := range cc.GetChanges() {
		role := consensus.Role(ctx[9*i])
		if c.GetType() != pb.ConfChangeRemoveNode && (role < consensus.Voter || role > consensus.StagedWitness ||
			binary.BigEndian.Uint64(ctx[9*i+1:]) == 0 || !consensus.ValidRaftID(c.GetNodeId())) {
			return false
		}
	}
	return true
}

func (p *Plugin) applyRoles(cc *pb.ConfChangeV2) {
	ctx := cc.GetContext()
	for i, c := range cc.GetChanges() {
		if c.GetType() == pb.ConfChangeRemoveNode {
			continue
		}
		role, node := consensus.Role(ctx[9*i]), binary.BigEndian.Uint64(ctx[9*i+1:])
		p.st.nodes[c.GetNodeId()] = node
		// A voter demoted in a joint change votes until raft leaves it:
		// its role changes then.
		if !slices.Contains(p.st.conf.GetLearnersNext(), c.GetNodeId()) {
			p.st.roles[c.GetNodeId()] = role
		}
	}
	for _, id := range p.st.conf.GetLearners() {
		if p.st.roles[id].Votes() {
			p.st.roles[id] = consensus.Learner
		}
	}
	// A member leaves only with the configuration: an outgoing voter
	// still votes until raft leaves the joint one.
	in := map[uint64]bool{}
	cs := p.st.conf
	for _, ids := range [][]uint64{cs.GetVoters(), cs.GetLearners(), cs.GetVotersOutgoing(), cs.GetLearnersNext()} {
		for _, id := range ids {
			in[id] = true
		}
	}
	for id := range p.st.roles {
		if !in[id] {
			delete(p.st.roles, id)
			delete(p.st.nodes, id)
		}
	}
}
