// Package nodekit is what a device running keywire needs around a Network
// besides the transport: its identity and roster kept on disk, a new
// Network's first owner, joining another device's Network as an owner
// (Join) or a member (JoinMember, OpenMember), a member's standing and
// word of its changes (StandingWatch), people answering pairings, members
// renewed, its own record published, and its relay list.
//
// Each piece stands alone. Storage goes through small interfaces
// (IdentityStore, keywire.RosterStore, RelayStore), with files and memory
// provided; every duration and bound is a field whose zero value takes the
// default named beside it.
//
// LAN discovery is in package lan and network change notifications in
// package netwatch, so that applications not using them do not build them.
package nodekit
