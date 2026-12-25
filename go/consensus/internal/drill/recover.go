package drill

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/openvandra/keywire/go/consensus"
)

// ErrMajorityReachable refuses a recovery while the group can still elect.
var ErrMajorityReachable = errors.New("drill: a majority of voters is reachable")

// Recovery is what a forced recovery decided.
type Recovery struct {
	Epoch consensus.Epoch
	// From is the Node whose applied state was chosen, and its index.
	From    uint64
	Applied uint64
	// Unknown lists entries held beyond any applied index: never
	// replayed, shown to a person.
	Unknown []string
	// Kept lists restrictions found only in a plugin's tail.
	Kept []string
}

// Recover starts a new epoch from the highest applied state among the
// reachable Nodes, with the union of their restrictions, and installs it
// on every one of them. A retry with the same op returns the same epoch.
func (n *Node) Recover(op string, force bool) (Recovery, error) {
	if r, ok := n.recovered[op]; ok {
		return r, nil
	}
	reach := append([]*Node{n}, n.net.Reachable(n.ID)...)
	if majority(n.cons.Members(), reach) && !force {
		return Recovery{}, ErrMajorityReachable
	}
	best := reach[0]
	maxN := uint64(0)
	for _, p := range reach {
		// A Node still joining an epoch competes with the document it
		// holds, but the new epoch must pass the one it joins.
		maxN = max(maxN, p.epoch().N)
		if best.doc.Epoch.Less(p.doc.Epoch) || (best.doc.Epoch == p.doc.Epoch && p.doc.Applied > best.doc.Applied) {
			best = p
		}
	}
	rec := Recovery{Epoch: consensus.Epoch{N: maxN + 1, Node: n.ID}, From: best.ID, Applied: best.doc.Applied}
	doc := best.doc.clone()
	doc.Epoch, doc.Recovering = rec.Epoch, true
	doc.Lineage = append(doc.Lineage, Revision{Epoch: best.doc.Epoch, Index: best.doc.Applied})
	// The epoch starts from a snapshot at index 1 at least: from index 0
	// a joiner would take its entries alone and build an empty document,
	// without the recovering state and the restrictions.
	doc.Applied = max(doc.Applied, 1)
	if cut := len(doc.Lineage) - maxLineage; cut > 0 {
		doc.Since = doc.Lineage[cut-1].Index
		doc.Lineage = doc.Lineage[cut:]
	}
	for k, g := range doc.Grants {
		if g.suspendable() {
			doc.Suspended[k] = true
		}
	}
	keep := func(r Restriction) {
		if r.Hi > doc.Records[r.Key()].Hi {
			doc.Records[r.Key()] = r
		}
	}
	for _, p := range reach {
		for _, r := range p.store {
			keep(r)
		}
		for _, r := range p.doc.Records {
			keep(r)
		}
		for _, e := range p.tail() {
			c, ok := decodeCommand(e.Data)
			switch {
			case ok && c.Kind == KindRestrict && c.Restriction != nil:
				if c.Restriction.Hi > doc.Records[c.Restriction.Key()].Hi {
					rec.Kept = append(rec.Kept, c.Restriction.Key())
				}
				keep(*c.Restriction)
			case e.Index > rec.Applied:
				rec.Unknown = append(rec.Unknown, fmt.Sprintf("%d:%s", e.Index, c.Op))
			}
		}
	}
	members, err := recoveryMembers(n.ID, reach)
	if err != nil {
		return Recovery{}, err
	}
	// Recorded before the configuration is installed, so a retry never
	// raises the epoch twice.
	n.recovered[op] = rec
	for _, p := range reach {
		if err := p.reform(doc.clone(), members); err != nil {
			return rec, err
		}
	}
	return rec, nil
}

// recoveryMembers keeps each survivor's role, then makes the result a
// valid group: with no voter left (the sole voter lost) the Node that
// recovers becomes the voter; two Node voters without a witness keep
// only that Node's vote, or the first voter's if it has none.
func recoveryMembers(self uint64, reach []*Node) ([]consensus.Member, error) {
	var members []consensus.Member
	for _, p := range reach {
		role := p.Role()
		if role == 0 {
			role = consensus.Learner
		}
		// A recovery forms a new epoch, another raft group: each survivor
		// takes its Node's id there.
		members = append(members, consensus.Member{ID: p.ID, Raft: p.ID, Role: role})
	}
	switch Validate(members) {
	case ErrNoVoter:
		for i := range members {
			if members[i].ID == self {
				members[i].Role = consensus.Voter
			}
		}
	case ErrTwoVoters:
		keep := self
		if i := slices.IndexFunc(members, func(m consensus.Member) bool { return m.ID == self }); members[i].Role != consensus.Voter {
			keep = members[slices.IndexFunc(members, func(m consensus.Member) bool { return m.Role == consensus.Voter })].ID
		}
		for i := range members {
			if members[i].Role == consensus.Voter && members[i].ID != keep {
				members[i].Role = consensus.Learner
			}
		}
	}
	return members, Validate(members)
}

// tail pages through what the plugin holds beyond the applied index.
func (n *Node) tail() []consensus.Entry {
	var out []consensus.Entry
	from := n.doc.Applied
	for {
		ents, next := n.cons.Tail(from, 64)
		out = append(out, ents...)
		if next == 0 {
			return out
		}
		from = next
	}
}

// reform makes doc this Node's document and starts the plugin on it,
// forced, with exactly members.
func (n *Node) reform(doc *Doc, members []consensus.Member) error {
	n.cons.Stop()
	n.volatile()
	n.doc, n.joining = doc, consensus.Epoch{}
	ref := n.snapshot()
	n.lastSnap, n.pinned = doc.Applied, ref.Digest
	return n.cons.Start(consensus.Start{Dir: n.dir, Epoch: doc.Epoch, Self: n.ID, Members: members, Snapshot: ref, Force: true})
}

func majority(members []consensus.Member, reach []*Node) bool {
	voters, up := 0, 0
	for _, m := range members {
		if !m.Role.Votes() {
			continue
		}
		voters++
		if slices.ContainsFunc(reach, func(p *Node) bool { return p.ID == m.ID }) {
			up++
		}
	}
	return 2*up > voters
}

// adopt joins a higher epoch's configuration from an empty log, so its
// leader sends the epoch's snapshot. It lists what this Node held that
// the winner does not, and keeps every restriction it knows, from its
// store, its document and its tail, to send again. Until the snapshot is
// installed the old document stays: it is what a later recovery on this
// Node starts from, at its own epoch.
func (n *Node) adopt(p *Node) {
	n.discard(p.doc)
	keep := func(r Restriction) {
		if r.Hi > n.store[r.Key()].Hi {
			n.store[r.Key()] = r
		}
	}
	for _, r := range n.doc.Records {
		keep(r)
	}
	for _, e := range n.tail() {
		if c, ok := decodeCommand(e.Data); ok && c.Kind == KindRestrict && c.Restriction != nil {
			keep(*c.Restriction)
		}
	}
	n.cons.Stop()
	n.volatile()
	n.joining = p.doc.Epoch
	// It joins under its Node's id, which the leader's change names: a
	// drill Node joins an epoch at most once.
	_ = n.cons.Start(consensus.Start{Dir: n.dir, Epoch: p.doc.Epoch, Self: n.ID, Members: p.cons.Members(), Force: true, Join: n.ID})
}

// discard sets Lost to the applied ranges of this Node's history that
// win does not hold, and Discarded to every op it still knows in them,
// from its ledger and its log, and to the ops of its unapplied tail.
func (n *Node) discard(win *Doc) {
	n.Discarded, n.Lost = nil, nil
	for _, s := range n.doc.history() {
		n.Lost = append(n.Lost, win.missing(s)...)
	}
	add := func(op string) {
		if len(n.Discarded) < maxDiscarded && !slices.Contains(n.Discarded, op) {
			n.Discarded = append(n.Discarded, op)
		}
	}
	for _, op := range n.doc.OpOrder {
		if !win.Holds(n.doc.Ops[op].At) && !strings.HasPrefix(op, "restrict/") {
			add(op)
		}
	}
	// The log is of the epoch the plugin runs: the one being joined, if
	// any.
	for from := uint64(0); ; {
		ents, next := n.cons.Tail(from, 64)
		for _, e := range ents {
			c, ok := decodeCommand(e.Data)
			if ok && c.Kind != KindRestrict && !win.Holds(Revision{Epoch: n.epoch(), Index: e.Index}) {
				add(c.Op)
			}
		}
		if next == 0 {
			break
		}
		from = next
	}
}

// gossipStatus compares (epoch, applied, hash) with every reachable
// peer: a higher epoch's document is adopted, a different hash at the
// same index stops widening on both, and a ready leader adds a Node of
// its epoch it does not know as a learner.
func (n *Node) gossipStatus() {
	for _, p := range n.net.Reachable(n.ID) {
		// A peer joining an epoch holds the old document under the new
		// membership: it is no source to adopt from.
		if n.epoch().Less(p.doc.Epoch) && !p.isJoining() {
			n.adopt(p)
			return
		}
		if n.doc.Epoch != p.epoch() {
			continue
		}
		for i, mine := range n.hashes {
			if theirs, ok := p.hashes[i]; ok && mine != theirs && p.joining == (consensus.Epoch{}) {
				n.Diverged, p.Diverged = true, true
			}
		}
		if n.Ready() && !slices.ContainsFunc(n.cons.Members(), func(m consensus.Member) bool { return m.ID == p.ID }) {
			_ = n.cons.Change([]consensus.Change{{Node: p.ID, Raft: p.ID, Role: consensus.Learner}})
		}
	}
}

// witnessHandOver moves leadership from a witness to a Node voter once
// that voter has caught up: a witness leads only to keep the group going.
func (n *Node) witnessHandOver() {
	if n.Role() != consensus.Witness || !n.Ready() {
		return
	}
	prog := n.cons.Progress()
	for _, m := range n.cons.Members() {
		if m.Role == consensus.Voter && prog[m.ID] >= n.doc.Applied && n.peer(m.ID) != nil {
			_ = n.cons.Transfer(m.ID)
			return
		}
	}
}

// Confirm ends recovering, as a person's review does.
func (n *Node) Confirm(op string) (*Pending, error) {
	return n.Write(Command{Op: op, Kind: KindConfirm})
}

// ConfirmGrant applies one suspended grant again.
func (n *Node) ConfirmGrant(op, target, perm string) (*Pending, error) {
	return n.Write(Command{Op: op, Kind: KindAllow, Key: grantKey(target, perm)})
}
