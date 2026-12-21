package raft

import (
	"slices"

	pb "go.etcd.io/raft/v3/raftpb"
)

// allowed reports whether m's sender, Node from, may send it, by the
// role this member's configuration gives it. A member is the raft id
// its configuration binds to from: a Node speaking under a raft id it
// does not hold there is no member.
//
// A leader's messages come from a voter of the configuration this member
// knows, either half of a joint one. One from any other Node, a stranger
// or a member known as a learner, is taken only when the host says a
// voter of the configuration vouches it leads at the message's term: a
// member that slept through the leader's promotion still follows it,
// while a Node that only claims a higher term never leads. Term orders
// messages; it makes no one a member.
func (p *Plugin) allowed(m *pb.Message, node uint64) bool {
	from := m.GetFrom()
	bound, member := p.st.nodes[from]
	member = member && bound == node
	switch t := m.GetType(); {
	case (t == pb.MsgProp || t == pb.MsgReadIndex) && m.GetTerm() != 0:
		// Raft attaches no term to these, and steps down for one higher
		// than its own or silently drops one lower, whoever sends it.
		return false
	case t == pb.MsgProp:
		// Forwarded proposals carry entries only: a membership change is
		// proposed by the leader itself, once its kernel checked it.
		for _, e := range m.GetEntries() {
			if e.GetType() != pb.EntryNormal {
				return false
			}
		}
		return member
	case leaderOnly(t):
		if member && p.votes(from) {
			return true
		}
		if !p.host.Leads(node, from, m.GetTerm()) {
			return false
		}
		p.lead.raft, p.lead.node = from, node
		return true
	case !member:
		return false
	case !p.votes(from):
		// A learner neither votes nor leads, nor moves the term: raft
		// steps down for any message of a higher one.
		return (t == pb.MsgAppResp || t == pb.MsgHeartbeatResp || t == pb.MsgReadIndex) && m.GetTerm() <= p.rn.BasicStatus().GetTerm()
	}
	return true
}

func leaderOnly(t pb.MessageType) bool {
	switch t {
	case pb.MsgApp, pb.MsgHeartbeat, pb.MsgSnap, pb.MsgReadIndexResp, pb.MsgTimeoutNow:
		return true
	}
	return false
}

// votes reports a voter of either half of the configuration.
func (p *Plugin) votes(id uint64) bool {
	return slices.Contains(p.st.conf.GetVoters(), id) || slices.Contains(p.st.conf.GetVotersOutgoing(), id)
}
