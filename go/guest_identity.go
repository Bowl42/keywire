package keywire

import (
	"time"

	"github.com/openvandra/keywire/go/internal/wirepb"
)

func guestIdentity(hello *wirepb.GuestHello, network NetworkID, key Key, now time.Time, ds ...Domain) (Peer, error) {
	if hello == nil {
		return Peer{}, errHandshake
	}
	if len(hello.Network) == 0 {
		if len(hello.Records) != 0 {
			return Peer{}, errHandshake
		}
		return Peer{Key: key, Role: RoleGuest, Guest: &GuestPeer{Anonymous: true}}, nil
	}
	if len(hello.Network) != 32 || NetworkID(hello.Network) == network {
		return Peer{}, errHandshake
	}
	g := NetworkID(hello.Network)
	state, err := freshRoster(g, hello.Records, now, ds...)
	if err != nil {
		return Peer{}, err
	}
	_, name, _ := state.Admit([32]byte(key), now)
	expires, ok := unexpiredMember(state, key, now)
	if !ok {
		return Peer{}, errHandshake
	}
	guest := &GuestPeer{Network: g, Expires: time.UnixMilli(int64(expires)), credentials: hello.Records}
	return Peer{Key: key, Name: name, Role: RoleGuest, Guest: guest}, nil
}

func sooner(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

func guestHello(cfg Config, share *wirepb.Token) *wirepb.GuestHello {
	h := &wirepb.GuestHello{Share: share, Features: cfg.features()}
	if cfg.Roster != nil {
		h.Network = cfg.Network[:]
		h.Records = cfg.Roster.Credentials(cfg.Keypair.Public)
	}
	return h
}

func guestGrantee(cfg Config) Grantee {
	if cfg.Roster == nil {
		return Grantee{ID: [32]byte(cfg.Keypair.Public), Anonymous: true}
	}
	return Grantee{ID: [32]byte(cfg.Network)}
}
