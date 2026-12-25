package group

import (
	"errors"
	"slices"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

// changeWait is how long a membership change may take, a new voter's
// catching up included.
const changeWait = 10 * time.Minute

// Changing is a membership change under way: it is answered once the
// configuration the plugin applied is the one asked for and raft has left
// the joint one, never before: adding voters only, the joint
// configuration's members are already those asked for.
type Changing struct {
	target   []consensus.Member
	done     chan struct{}
	err      error
	deadline time.Duration
}

// Done is closed once the change is answered.
func (c *Changing) Done() <-chan struct{} { return c.done }

// Err is why the change did not apply; nil once it did.
func (c *Changing) Err() error { return c.err }

func (c *Changing) finish(err error) {
	select {
	case <-c.done:
	default:
		c.err = err
		close(c.done)
	}
}

// ChangeMembers starts a membership change made of cs, after checking
// that the result is a valid configuration whose voters reachable now
// are a majority of it. A Node that is to vote and does not yet is added
// as a learner first, and given its role once it has caught up; every
// vote that changes then changes in one joint step, so no configuration
// between the two is ever used. One change at a time.
func (n *Node) ChangeMembers(cs ...consensus.Change) (*Changing, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	cur := n.cons.Members()
	next := cur
	unnamed := false
	for _, c := range cs {
		if c.Role == consensus.StagedWitness {
			return nil, ErrBadMember
		}
		// A witness, staged or not, is known from the configuration, which
		// every member holds; a Node run as a witness and not yet a
		// member, by what it says of itself.
		witness := slices.ContainsFunc(cur, func(m consensus.Member) bool {
			return m.ID == c.Node && (m.Role == consensus.Witness || m.Role == consensus.StagedWitness)
		})
		if !c.Remove && c.Role != consensus.Witness && (witness || n.witnessNode(c.Node)) {
			return nil, ErrWitnessRole
		}
		// A Node joining is added under the raft id its join drew, never
		// one bound to another Node, even one this change removes: raft
		// would take the change for that member's.
		if !c.Remove && slices.ContainsFunc(cur, func(m consensus.Member) bool { return m.Raft == c.Raft && m.ID != c.Node }) {
			return nil, ErrRaftIDBound
		}
		// A Node staged that joined again is staged again under the raft
		// id its new join drew; a voter keeps its own.
		if !c.Remove && c.Raft != 0 && slices.ContainsFunc(cur, func(m consensus.Member) bool {
			return m.ID == c.Node && m.Raft != c.Raft && m.Role.Votes()
		}) {
			return nil, ErrVoterRaftID
		}
		unnamed = unnamed || !c.Remove && c.Raft == 0 && !slices.ContainsFunc(next, func(m consensus.Member) bool { return m.ID == c.Node })
		next = applyChange(next, c)
	}
	if err := Validate(next); err != nil {
		return nil, err
	}
	// What a person asks for has one witness, a staged one included: no
	// new witness while another is staged.
	witnesses := 0
	for _, m := range next {
		if m.Role == consensus.Witness || m.Role == consensus.StagedWitness {
			witnesses++
		}
	}
	if witnesses > 1 {
		return nil, ErrTooManyVotes
	}
	if unnamed {
		return nil, ErrBadMember
	}
	if !n.majority(next) {
		return nil, ErrNoMajority
	}
	if n.change != nil {
		return nil, consensus.ErrBusy
	}
	if !n.ready() {
		return nil, consensus.ErrNotLeader
	}
	c := &Changing{target: next, done: make(chan struct{}), deadline: n.cfg.Clock.Now() + changeWait}
	n.change = c
	n.advanceChange()
	return c, nil
}

// advanceChange takes the change under way its next step: it ends once
// the applied configuration is the one asked for.
func (n *Node) advanceChange() {
	c := n.change
	if c == nil {
		return
	}
	cur := n.cons.Members()
	var err error
	switch {
	case sameMembers(cur, c.target) && !n.cons.Status().Joint:
	case n.cfg.Clock.Now() > c.deadline:
		err = ErrExpired
	case !n.ready():
		// Another leader may still apply what this one proposed: the
		// person reads the configuration again.
		err = consensus.ErrNotLeader
	default:
		if err = n.changeStep(cur, c.target); err == nil || errors.Is(err, consensus.ErrBusy) {
			return
		}
	}
	c.finish(err)
	n.change = nil
}

// changeStep proposes the next step from cur to target: new voters and
// witnesses as learners, then, once each has caught up, every remaining
// change at once. A new member joins with an empty log and catches up
// from a snapshot, which raft takes only if it names the member: one
// first named in the joint step could not, as no snapshot is taken in a
// joint configuration, and the joint one needing its vote would never be
// left.
func (n *Node) changeStep(cur, target []consensus.Member) error {
	var learners, rest []consensus.Change
	prog := n.cons.Progress()
	for _, m := range target {
		i := slices.IndexFunc(cur, func(x consensus.Member) bool { return x.ID == m.ID })
		switch {
		case i >= 0 && cur[i].Raft != m.Raft && cur[i].Role.Votes():
			return ErrVoterRaftID
		case i >= 0 && cur[i].Raft != m.Raft:
			// Its Node joined again and holds the new raft id only: the old
			// one, voting for nothing, leaves as the new one is staged.
			role := consensus.Learner
			if m.Role == consensus.Witness || m.Role == consensus.StagedWitness {
				role = consensus.StagedWitness
			}
			learners = append(learners, consensus.Change{Node: m.ID, Remove: true}, consensus.Change{Node: m.ID, Raft: m.Raft, Role: role})
			continue
		case i >= 0 && cur[i].Role == m.Role:
			continue
		case i < 0 && m.Role.Votes():
			// A witness is staged as one, in the configuration every
			// member and every restart reads: it becomes nothing else.
			role := consensus.Learner
			if m.Role == consensus.Witness {
				role = consensus.StagedWitness
			}
			learners = append(learners, consensus.Change{Node: m.ID, Raft: m.Raft, Role: role})
		case i < 0:
		case m.Role.Votes() && !cur[i].Role.Votes() && prog[m.ID] < n.m.Applied():
			return consensus.ErrBusy
		}
		rest = append(rest, consensus.Change{Node: m.ID, Raft: m.Raft, Role: m.Role})
	}
	var dropped []consensus.Change
	for _, m := range cur {
		if !slices.ContainsFunc(target, func(x consensus.Member) bool { return x.ID == m.ID }) {
			rest = append(rest, consensus.Change{Node: m.ID, Remove: true})
			if !m.Role.Votes() {
				dropped = append(dropped, consensus.Change{Node: m.ID, Remove: true})
			}
		}
	}
	if len(learners) > 0 {
		// Members that vote for nothing and are dropped go with the
		// staging, as no quorum needs them: a staged witness replaced
		// would otherwise stand beside the new one, and a configuration
		// holds one staged witness at most.
		return n.cons.Change(append(learners, dropped...))
	}
	if len(rest) == 0 {
		// Raft leaves the joint configuration by itself.
		return consensus.ErrBusy
	}
	if !n.majority(target) {
		return consensus.ErrBusy
	}
	return n.cons.Change(rest)
}

func sameMembers(a, b []consensus.Member) bool {
	if len(a) != len(b) {
		return false
	}
	for _, m := range a {
		if !slices.Contains(b, m) {
			return false
		}
	}
	return true
}
