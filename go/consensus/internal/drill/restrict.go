package drill

import "fmt"

// Restrict takes a restriction on this Node without the group: it is
// persisted and in effect before Restrict returns, then spread to every
// reachable peer and proposed to the group.
func (n *Node) Restrict(target string, gen uint64, effect, by string) Restriction {
	r := Restriction{Target: target, Gen: gen, Effect: effect, Origin: n.ID, By: by}
	r.Hi = n.store[r.Key()].Hi + 1
	n.store[r.Key()] = r
	n.spread(r)
	n.propose(r)
	return r
}

// receive keeps a peer's record if its hi is above the one held and
// passes it on. The caller was authorized once, on the origin; peers
// check only the origin and the generation.
func (n *Node) receive(r Restriction) {
	if r.Hi <= n.store[r.Key()].Hi {
		return
	}
	n.store[r.Key()] = r
	n.spread(r)
}

func (n *Node) spread(r Restriction) {
	for _, p := range n.net.Reachable(n.ID) {
		p.receive(r)
	}
}

func (n *Node) propose(r Restriction) {
	op := fmt.Sprintf("restrict/%s/%d", r.Key(), r.Hi)
	_, _ = n.Write(Command{Op: op, Kind: KindRestrict, Restriction: &r})
}

// resendRestrictions proposes every record the group has not yet
// committed at the held hi, and spreads it again. One message carries the
// whole record however many seqs it covers.
func (n *Node) resendRestrictions() {
	for k, r := range n.store {
		if n.doc.Records[k].Hi >= r.Hi {
			continue
		}
		n.spread(r)
		n.propose(r)
	}
}

// IsCommitted reports whether the group committed r's hi or above.
func (n *Node) IsCommitted(r Restriction) bool { return n.doc.Records[r.Key()].Hi >= r.Hi }
