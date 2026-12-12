package keywire

import (
	"time"

	"github.com/Bowl42/keywire/go/internal/wirepb"
)

func admitGuest(cfg Config, hello *wirepb.GuestHello, key Key, now time.Time) (Peer, error) {
	if cfg.Guests == nil {
		return Peer{}, errHandshake
	}
	node, ok := cfg.Roster.NodeOf(cfg.Keypair.Public)
	if !ok {
		return Peer{}, errHandshake
	}
	// A transit guest must already have an anonymous share. Check the
	// shape before any roster holds, grant callbacks or success reply.
	if cfg.transitTarget && (hello.GetShare() == nil || len(hello.GetNetwork()) != 0) {
		return Peer{}, errHandshake
	}
	if cfg.AnonymousGuestsOnly && len(hello.GetNetwork()) != 0 {
		return Peer{}, errHandshake
	}
	peer, err := guestIdentity(hello, cfg.Network, key, now, cfg.Domain)
	if err != nil {
		return Peer{}, err
	}

	var token Token
	if hello.Share != nil {
		token, err = verifyToken(hello.Share, cfg.Network, now, cfg.Domain)
		if err != nil || token.Kind != TokenShare || token.Node != node || token.Grantee != peer.Grantee() {
			return Peer{}, errHandshake
		}
		if cfg.guestEpoch != nil {
			peer.Guest.epoch = cfg.guestEpoch()
		}
	}
	// Revocations: the guest's credentials judged against a copy of its
	// Network's guest roster, tracked or, with a share, reserved.
	if g := cfg.guestRosters; g != nil && !peer.Guest.Anonymous {
		// Read before judging: a change after it is seen once tracked.
		peer.Guest.gen = g.changes.Load()
		e, err := g.hold(peer.Guest.Network, hello.Share != nil)
		if err != nil {
			g.report(peer.Guest.Network, err)
			return Peer{}, errHandshake
		}
		if e != nil {
			peer.Guest.roster = e
			if !e.admits(peer.Guest.credentials, key, now) {
				releaseGuest(cfg, peer)
				return Peer{}, errHandshake
			}
		}
	}
	if hello.Share != nil {
		grant, expires, ok := cfg.Guests.Admit(token.Share, peer.Grantee())
		if len(grant) > 4096 {
			releaseGuest(cfg, peer)
			return Peer{}, errHandshake
		}
		if !ok || !expires.IsZero() && !expires.After(now) {
			releaseGuest(cfg, peer)
			return Peer{}, ErrShareEnded
		}
		if e := peer.Guest.roster; e != nil {
			tracked := e.isSaved()
			if err := cfg.guestRosters.commit(e); err != nil {
				cfg.guestRosters.report(peer.Guest.Network, err)
				releaseGuest(cfg, peer)
				return Peer{}, errHandshake
			}
			// Its own tracking changes nothing it was judged against.
			if !tracked && peer.Guest.gen+1 == cfg.guestRosters.changes.Load() {
				peer.Guest.gen++
			}
		}
		peer.Guest.shared = true
		peer.Guest.Share, peer.Guest.Grant = token.Share, append([]byte(nil), grant...)
		peer.Guest.Expires = sooner(peer.Guest.Expires, sooner(token.Expires, expires))
	}
	if cfg.guestAdmitted != nil {
		cfg.guestAdmitted(key)
	}
	return peer, nil
}
