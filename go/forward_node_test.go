package keywire

// nodeOf is the owner Node whose key is k in n's roster, or zero.
func nodeOf(n *Network, k Key) NodeID {
	for _, o := range n.cfg.Roster.Owners() {
		if o.NoiseKey == k {
			return o.Node
		}
	}
	return NodeID{}
}
