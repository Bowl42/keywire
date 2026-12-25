package drill

import (
	"cmp"
	"errors"
	"slices"

	"github.com/openvandra/keywire/go/consensus"
)

// Candidate is a Node a person may make a member.
type Candidate struct {
	ID uint64
	// Online is how long the Node was online in the last week.
	Online  float64
	Witness bool
}

// Plan is a recommended configuration and what it costs.
type Plan struct {
	Members []consensus.Member
	// Warning states what the configuration cannot survive.
	Warning string
	// AddWitness recommends adding a witness.
	AddWitness bool
}

// NoWitnessCost is what a two-Node Network without a witness gives up.
const NoWitnessCost = "without a witness, writes stop while the voter is down or asleep and only restrictions work; " +
	"if the voter is lost, writes it confirmed can be lost and a person must recover"

// Recommend picks voters among the Nodes online longest.
func Recommend(cands []Candidate) Plan {
	var nodes, witnesses []Candidate
	for _, c := range cands {
		if c.Witness {
			witnesses = append(witnesses, c)
		} else {
			nodes = append(nodes, c)
		}
	}
	slices.SortStableFunc(nodes, func(a, b Candidate) int { return cmp.Compare(b.Online, a.Online) })
	voters := 0
	switch {
	case len(nodes) <= 1:
		voters = len(nodes)
	case len(nodes) == 2 && len(witnesses) > 0:
		voters = 2
	case len(nodes) == 2:
		voters = 1
	case len(nodes) < 5:
		voters = 3
	default:
		voters = 5
	}
	var p Plan
	for i, c := range nodes {
		role := consensus.Learner
		if i < voters {
			role = consensus.Voter
		}
		p.Members = append(p.Members, consensus.Member{ID: c.ID, Raft: c.ID, Role: role})
	}
	if len(nodes) == 2 && len(witnesses) > 0 {
		p.Members = append(p.Members, consensus.Member{ID: witnesses[0].ID, Raft: witnesses[0].ID, Role: consensus.Witness})
	}
	if len(nodes) == 2 && len(witnesses) == 0 {
		p.AddWitness, p.Warning = true, NoWitnessCost
	}
	return p
}

// Configuration errors.
var (
	ErrTwoVoters    = errors.New("two voters without a witness: either one down stops writes; use one voter and a learner, or add a witness")
	ErrTooManyVotes = errors.New("at most 5 voters, at most one of them a witness")
	ErrNoVoter      = errors.New("a group needs a voter")
	ErrNoMajority   = errors.New("the reachable voters would not be a majority of the new configuration")
)

// Validate checks a configuration against the group's rules.
func Validate(ms []consensus.Member) error {
	voters, witnesses := 0, 0
	for _, m := range ms {
		switch m.Role {
		case consensus.Voter:
			voters++
		case consensus.Witness:
			witnesses++
		}
	}
	switch {
	case voters+witnesses == 0 || voters == 0:
		return ErrNoVoter
	case voters+witnesses > 5 || witnesses > 1:
		return ErrTooManyVotes
	case voters == 2 && witnesses == 0:
		return ErrTwoVoters
	}
	return nil
}

func applyChange(ms []consensus.Member, c consensus.Change) []consensus.Member {
	raft := c.Raft
	if i := slices.IndexFunc(ms, func(m consensus.Member) bool { return m.ID == c.Node }); i >= 0 {
		raft = ms[i].Raft
	}
	out := slices.DeleteFunc(slices.Clone(ms), func(m consensus.Member) bool { return m.ID == c.Node })
	if !c.Remove {
		out = append(out, consensus.Member{ID: c.Node, Raft: raft, Role: c.Role})
	}
	return out
}

// ChangeMembers proposes one membership change after checking that the
// result is a valid configuration whose majority is reachable now.
func (n *Node) ChangeMembers(c consensus.Change) error {
	next := applyChange(n.cons.Members(), c)
	if err := Validate(next); err != nil {
		return err
	}
	if !majority(next, append([]*Node{n}, n.net.Reachable(n.ID)...)) {
		return ErrNoMajority
	}
	return n.cons.Change([]consensus.Change{c})
}
