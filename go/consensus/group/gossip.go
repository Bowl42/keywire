package group

import (
	"encoding/json"
	"maps"
	"slices"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

// Kernel messages between members: the plugin's own, and the kernel's
// status each member gossips.
const (
	kindRaft byte = iota + 1
	kindStatus
	kindStampAsk
	kindStamp
)

// State hashes are taken every hashEvery applied indexes and the last
// keptHashes kept: two members are compared only within that window, so
// one that lags further is compared once it catches up.
const (
	hashEvery  = 64
	keptHashes = 16
	// heardWithin is how recently a member must have been heard from to
	// count as reachable for a membership change.
	heardWithin = 5 * time.Second
)

func envelope(kind byte, b []byte) []byte { return append([]byte{kind}, b...) }

// status is what a member gossips: its epoch, applied index and the
// state hashes it holds.
type status struct {
	Epoch   consensus.Epoch     `json:"epoch"`
	Applied uint64              `json:"applied"`
	Hashes  map[uint64][32]byte `json:"hashes"`
	// Witness says the Node runs as a witness.
	Witness bool `json:"witness,omitempty"`
	// Leader is the leader the Node follows, under raft id LeaderRaft,
	// in Term, under the configuration applied at Conf.
	Leader     uint64 `json:"leader,omitempty"`
	LeaderRaft uint64 `json:"leader_raft,omitempty"`
	Term       uint64 `json:"term,omitempty"`
	Conf       uint64 `json:"conf,omitempty"`
}

// said is the leader a member last said it follows, under raft id raft,
// at term, under the configuration it had applied at conf.
type said struct{ leader, raft, term, conf uint64 }

func (n *Node) recv(from uint64, msg []byte) {
	if len(msg) == 0 || n.failed != nil {
		return
	}
	n.heard[from] = n.cfg.Clock.Now()
	switch msg[0] {
	case kindRaft:
		// The plugin takes from each sender what its role allows.
		n.cons.Recv(from, msg[1:])
	case kindStatus:
		var s status
		if json.Unmarshal(msg[1:], &s) == nil {
			if s.Witness {
				n.witnesses[from] = true
			} else {
				delete(n.witnesses, from)
			}
			if s.Epoch == n.cons.Status().Epoch && n.votes(from) {
				n.leaders[from] = said{s.Leader, s.LeaderRaft, s.Term, s.Conf}
			} else {
				delete(n.leaders, from)
			}
			n.compare(from, s)
		}
	case kindStampAsk, kindStamp:
		var s stampMsg
		if json.Unmarshal(msg[1:], &s) != nil {
			return
		}
		if msg[0] == kindStampAsk {
			n.answerStamp(from, s)
		} else {
			n.gotStamp(from, s)
		}
	}
}

func (n *Node) remember() {
	n.hashes[n.m.Applied()] = n.m.Hash()
	for len(n.hashes) > keptHashes {
		delete(n.hashes, slices.Min(slices.Collect(maps.Keys(n.hashes))))
	}
	n.hashesDirty = true
}

// gossip sends this Node's status to every other member. A Node that
// applied nothing since its last hash hashes where it stands, so members
// idle at the same index compare there. A Node still joining says only
// that it is there, so the leader may count it reachable.
func (n *Node) gossip() {
	if n.m == nil && n.join != nil {
		n.sendStatus(status{Epoch: n.join.Epoch})
	}
	if n.m == nil {
		return
	}
	if _, ok := n.hashes[n.m.Applied()]; !ok {
		n.remember()
	}
	if err := n.saveHashes(); err != nil {
		n.fail(err)
		return
	}
	n.sendStatus(status{Epoch: n.m.Epoch(), Applied: n.m.Applied(), Hashes: n.hashes})
}

func (n *Node) sendStatus(s status) {
	s.Witness = n.cfg.Witness
	// A leader removed or demoted stays raft's leader here until the
	// next election: only one that votes in the configuration applied is
	// named.
	if st := n.cons.Status(); st.Leader != 0 && n.votes(st.Leader) {
		s.Leader, s.LeaderRaft, s.Term, s.Conf = st.Leader, st.LeaderRaft, st.Term, st.Conf
	}
	b, err := json.Marshal(s)
	if err != nil {
		return
	}
	for _, m := range n.cons.Members() {
		if m.ID != n.cfg.Self {
			n.cfg.Transport.Send(m.ID, envelope(kindStatus, b))
		}
	}
}

// compare records divergence when a member of the same epoch
// holds another state at an index both hashed; only a member's hashes
// count. A Node joins only by a membership change a person asked for,
// never by gossiping.
func (n *Node) compare(from uint64, s status) {
	if n.m == nil || s.Epoch != n.m.Epoch() || n.diverged {
		return
	}
	if !slices.ContainsFunc(n.cons.Members(), func(m consensus.Member) bool { return m.ID == from }) {
		return
	}
	for i, mine := range n.hashes {
		if theirs, ok := s.Hashes[i]; ok && theirs != mine {
			n.diverged, n.hashesDirty = true, true
		}
	}
	if err := n.saveHashes(); err != nil {
		n.fail(err)
	}
}

// vouched reports whether a voter of the configuration, other than id,
// last said id leads at term. Only a voter's word is kept, as it
// arrives: a learner's counts for nothing, as its vote does, and is not
// kept for when it is promoted. The sayer must still be a voter when the
// word is used, and must have said it under this Node's configuration or
// a later one: a member that slept through a change follows a leader
// the voters it knows follow, while a word said before a removal, or
// once its term passed, does not admit the Node it named. A member that
// slept while every other voter it knows was replaced, or removed, so
// that it is the only one left of them, follows no one, and needs
// recovering.
func (n *Node) vouched(id, raft, term uint64) bool {
	st := n.cons.Status()
	for _, m := range n.cons.Members() {
		if s, ok := n.leaders[m.ID]; ok && m.ID != id && m.Role.Votes() && s.leader == id && s.raft == raft && s.term == term && term >= st.Term && s.conf >= st.Conf {
			return true
		}
	}
	return false
}

// votes reports a voter of the configuration.
func (n *Node) votes(id uint64) bool {
	return slices.ContainsFunc(n.cons.Members(), func(m consensus.Member) bool { return m.ID == id && m.Role.Votes() })
}
