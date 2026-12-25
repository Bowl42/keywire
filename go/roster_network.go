package keywire

import "github.com/openvandra/keywire/go/internal/roster"

// NetworkName is the name chosen by the highest-sequence current owner record.
func (r *Roster) NetworkName() (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state.NetworkName()
}

// ValidName reports whether name may name a device or a Network:
// 1 to 64 bytes of UTF-8 with no control, format, line or paragraph
// separator characters, and no white space at either end.
func ValidName(name string) bool { return roster.ValidName(name) }
