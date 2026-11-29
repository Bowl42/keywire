package keywire

// Pristine reports whether the roster contains only this Node's genesis records.
func (r *Roster) Pristine(signing [32]byte, noise Key) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state.Pristine(signing, [32]byte(noise))
}
