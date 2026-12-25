package group

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

const (
	// stampEvery is how often a ready leader confirms with a majority
	// that it still leads: 10 s.
	stampEvery = 50
	// freshFor bounds the age of an accepted stamp.
	freshFor = time.Hour
)

// stamp proves that a majority confirmed index of epoch as committed no
// earlier than at, on this Node's clock. Its age only grows: at is set
// from when it was asked for, never from when it arrived.
type stamp struct {
	epoch consensus.Epoch
	index uint64
	at    time.Duration
}

// stampMsg asks the leader for its stamp, with the asker's clock at T;
// the answer echoes T and says how old the stamp was when sent.
type stampMsg struct {
	T     time.Duration   `json:"t"`
	Age   time.Duration   `json:"age,omitempty"`
	Epoch consensus.Epoch `json:"epoch"`
	Index uint64          `json:"index,omitempty"`
}

// stampRound has a ready leader ask a majority for its read index every
// stampEvery ticks; learners never lead, so never originate one.
func (n *Node) stampRound() {
	if n.ticks%stampEvery != 0 || !n.ready() {
		return
	}
	n.stampSeq++
	n.stampAsk, n.stampSent = fmt.Sprintf("s/%s/%d", n.incarnation, n.stampSeq), n.cfg.Clock.Now()
	_ = n.cons.ReadIndex([]byte(n.stampAsk))
}

// stamped is a read index for this Node's own stamp round.
func (n *Node) stamped(ctx string, index uint64) bool {
	if ctx != n.stampAsk || n.m == nil {
		return false
	}
	n.keep(stamp{epoch: n.m.Epoch(), index: index, at: n.stampSent})
	return true
}

// askStamp has a member that does not lead ask the leader for its stamp.
func (n *Node) askStamp() {
	s := n.cons.Status()
	if n.m == nil || s.Leads || s.Leader == 0 || !n.member() {
		return
	}
	if b, err := json.Marshal(stampMsg{T: n.cfg.Clock.Now(), Epoch: n.m.Epoch()}); err == nil {
		n.cfg.Transport.Send(s.Leader, envelope(kindStampAsk, b))
	}
}

// answerStamp sends a member the leader's stamp as old as it is now.
func (n *Node) answerStamp(from uint64, ask stampMsg) {
	if !n.ready() || !n.hasStamp || ask.Epoch != n.stamp.epoch {
		return
	}
	b, err := json.Marshal(stampMsg{T: ask.T, Age: n.cfg.Clock.Now() - n.stamp.at, Epoch: n.stamp.epoch, Index: n.stamp.index})
	if err == nil {
		n.cfg.Transport.Send(from, envelope(kindStamp, b))
	}
}

// gotStamp takes the leader's answer: the stamp is as old as it was
// when sent plus the whole round trip. A Node still joining takes none.
func (n *Node) gotStamp(from uint64, a stampMsg) {
	if n.m == nil || from != n.cons.Status().Leader || a.Epoch != n.m.Epoch() || a.T > n.cfg.Clock.Now() || a.Age < 0 || !n.member() {
		return
	}
	n.keep(stamp{epoch: a.Epoch, index: a.Index, at: a.T - a.Age})
}

func (n *Node) keep(s stamp) {
	if !n.hasStamp || s.at > n.stamp.at {
		n.stamp, n.hasStamp = s, true
	}
}

func (n *Node) member() bool {
	return slices.ContainsFunc(n.cons.Members(), func(m consensus.Member) bool { return m.ID == n.cfg.Self })
}

// soleVoter is a group whose only vote is this Node's: its own majority.
func (n *Node) soleVoter() bool {
	votes, mine := 0, false
	for _, m := range n.cons.Members() {
		if m.Role.Votes() {
			votes++
			mine = mine || m.ID == n.cfg.Self
		}
	}
	return votes == 1 && mine
}

// Fresh reports whether this Node has recent confirmation. It holds
// a stamp younger than freshFor whose index it has applied, or is the
// group's only voter; never after its state hash diverged.
func (n *Node) Fresh() bool {
	age, ok := n.StampAge()
	return ok && age < freshFor
}

// StampAge is how old this Node's freshness proof is; false if it holds
// none it can use.
func (n *Node) StampAge() (time.Duration, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	switch {
	case n.failed != nil || n.diverged || n.m == nil:
		return 0, false
	case n.soleVoter():
		return 0, true
	case !n.hasStamp || n.stamp.epoch != n.m.Epoch() || n.m.Applied() < n.stamp.index:
		return 0, false
	}
	return n.cfg.Clock.Now() - n.stamp.at, true
}
