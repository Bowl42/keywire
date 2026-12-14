package keywire

// Retired reports whether the genesis owner, the one whose key the
// NetworkID was derived from, has been retired (Roster.RemoveOwner): its
// grants no longer count here, though devices that do not read
// genesis-retire records still count them (spec/roster.md, Retirement).
func (r *Roster) Retired() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state.Retired()
}

// Orphaned reports whether the genesis owner has been retired and no
// owner is left, as when owners' keys were taken and used against each
// other: the roster admits no one and cannot be repaired; the devices
// need a new Network.
func (r *Roster) Orphaned() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state.Orphaned()
}
