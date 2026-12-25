package group

import "github.com/openvandra/keywire/go/consensus"

// asWitness refuses a configuration giving this Node, run as a witness,
// any role but Witness, or binding its raft id to another Node. One the
// log or a leader made may also hold it as a StagedWitness, catching up
// before it votes. Form and Join, what a person asks, take only Witness.
func (n *Node) asWitness(members []consensus.Member, staged bool) error {
	if !n.cfg.Witness {
		return nil
	}
	self := n.cons.Status().Raft
	for _, m := range members {
		if m.ID == n.cfg.Self {
			if m.Role != consensus.Witness && (!staged || m.Role != consensus.StagedWitness) {
				return ErrWitnessRole
			}
			if staged && self != 0 && m.Raft != self {
				return ErrWitnessRole
			}
			continue
		}
		if staged && self != 0 && m.Raft == self {
			return ErrWitnessRole
		}
	}
	return nil
}

// asked refuses a role only a change under way gives.
func asked(members []consensus.Member) error {
	for _, m := range members {
		if m.Role == consensus.StagedWitness {
			return ErrBadMember
		}
	}
	return nil
}

// witnessNode reports a Node run as a witness, by what it says of itself.
func (n *Node) witnessNode(id uint64) bool {
	return n.witnesses[id] || id == n.cfg.Self && n.cfg.Witness
}
