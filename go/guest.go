package keywire

import (
	"context"
	"crypto/ed25519"
	"time"
)

// RoleGuest is a Network device or anonymous browser admitted as a guest.
// It is never in the roster.
const RoleGuest Role = 3

// Grantee identifies a guest Network or an anonymous Noise static key.
type Grantee struct {
	// ID is the guest Network's NetworkID, or the anonymous guest's static
	// key.
	ID [32]byte
	// Anonymous says ID is a static key.
	Anonymous bool
}

// GuestPeer is what let a guest in.
type GuestPeer struct {
	// Network is the guest's Network, zero for an anonymous guest.
	Network NetworkID
	// Anonymous says the guest proved only its static key.
	Anonymous bool
	// Share is zero for a guest that may only redeem an invite.
	Share [16]byte
	// Grant is the share's grant, as the application defined it.
	Grant []byte
	// Expires is when the share ends and the connection with it; zero
	// for a share that does not expire.
	Expires time.Time
	shared  bool
	epoch   uint64
	node    NodeID
	// pairing is a device let into a relay only to pair with node; knock,
	// one that pairs without an invite.
	pairing bool
	knock   bool
	// credentials are the records a Network guest proved itself with, kept
	// to verify a name proof beside them and to judge it again as its
	// Network's guest roster changes.
	credentials [][]byte
	// roster is the guest roster of its Network the connection holds, nil
	// if that Network was not tracked; gen is the count of guest roster
	// changes (guestRosters.changes) when it was judged.
	roster *guestRoster
	gen    uint64
}

// Guests is the application's authority on shares and invite redemption.
// Its methods run on connection goroutines, concurrently.
type Guests interface {
	// Admit says whether the share, which this Node signed for grantee,
	// still lets it in, and with what grant until when (zero for no end).
	// A share it no longer admits is told ErrShareEnded.
	Admit(share [16]byte, grantee Grantee) (grant []byte, expires time.Time, ok bool)
	// Accept redeems an invite: it returns a share token (Network.SignShare)
	// for request.Grantee, or an error, which the guest is told as
	// ErrRefused, or ErrBusy if it wraps ErrBusy. It may wait until ctx
	// ends.
	Accept(ctx context.Context, request AcceptRequest) (share []byte, err error)
}

// AcceptRequest is a guest redeeming an invite, for Guests.Accept.
type AcceptRequest struct {
	// Share is the invite's share id.
	Share [16]byte
	// InviteKey is the invite's public key, whose private half the guest
	// proved.
	InviteKey ed25519.PublicKey
	// Grant is the invite's grant, as the application defined it.
	Grant []byte
	// Grantee is the guest a share would be for.
	Grantee Grantee
	// Data is what the application has the guest bring, at most
	// MaxInviteData bytes. keywire only bounds it: Guests.Accept reads it.
	Data []byte
	// Device is the guest's static key.
	Device Key
	// NetworkName is the guest Network's name, as records it brought
	// proved it, or "" if it brought none. An anonymous guest has none.
	NetworkName string
}

// MaxInviteData bounds the data a guest brings to redeem an invite, in bytes.
const MaxInviteData = 1024

// MaxNameRecords bounds the roster records a guest brings to prove its
// Network's name when it redeems an invite: Roster.NameProof(key,
// MaxNameRecords) gives them.
const MaxNameRecords = 4

// Grantee returns the identity of a peer with RoleGuest.
func (p Peer) Grantee() Grantee {
	if p.Guest.Anonymous {
		return Grantee{ID: [32]byte(p.Key), Anonymous: true}
	}
	return Grantee{ID: [32]byte(p.Guest.Network)}
}
