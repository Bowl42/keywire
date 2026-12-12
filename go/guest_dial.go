package keywire

import (
	"context"
	"errors"
	"time"

	"github.com/Bowl42/keywire/go/dialpolicy"
	"github.com/Bowl42/keywire/go/internal/domain"
	"github.com/Bowl42/keywire/go/internal/mux"
	"github.com/Bowl42/keywire/go/internal/strictpb"
	"github.com/Bowl42/keywire/go/internal/wirepb"
	"github.com/Bowl42/keywire/go/internal/wspath"
)

// DialGuest connects, as a guest of the Network s, to its Node with static
// key node at a WebSocket url, with a share token the Node signed for this
// device's Network. A nil share connects only to redeem an invite
// (Conn.AcceptInvite). A guest is in no roster: the Conn is its handle,
// on which it opens and accepts streams, and the Network closes it with
// itself.
func (n *Network) DialGuest(ctx context.Context, url string, s NetworkID, node Key, share []byte) (*Conn, error) {
	c, err := dialGuest(ctx, url, s, node, share, n.cfg)
	if err != nil {
		return nil, err
	}
	if c = n.track(c, false); c == nil {
		return nil, ErrClosed
	}
	// A change before it was tracked told it nothing.
	if c.pusher != nil {
		c.pusher.notify()
	}
	return c, nil
}

// DialAnonymous is DialGuest for a device of no Network, which proves only
// its static key, for a share signed for that key. app is the application
// identifier, as Config.App; the limits are DefaultLimits. The caller owns
// the connection.
func DialAnonymous(ctx context.Context, app, url string, s NetworkID, node Key, static Keypair, share []byte, ds ...Domain) (*Conn, error) {
	return dialGuest(ctx, url, s, node, share, Config{Domain: domain.Choose(ds), App: app, Keypair: static, Limits: DefaultLimits()})
}

func dialGuest(ctx context.Context, url string, s NetworkID, node Key, share []byte, cfg Config) (*Conn, error) {
	if !ValidApp(cfg.App) {
		return nil, errors.New("keywire: the application must be 1 to 64 bytes of a-z, 0-9, ., - or _")
	}
	if err := checkURL(url); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.Limits.HandshakeTimeout)
	defer cancel()
	wire, err := guestShare(share, s, guestGrantee(cfg), node, cfg.Domain)
	if err != nil {
		return nil, err
	}
	ws, err := wspath.Dial(dialpolicy.WithPolicy(ctx, cfg.DialPolicy), url, maxWireMessage)
	if err != nil {
		return nil, err
	}
	c, err := dialGuestPath(ctx, ws, cfg, s, node, wire, false)
	if err != nil {
		_ = ws.Close()
	}
	return c, err
}

func guestShare(encoded []byte, network NetworkID, grantee Grantee, node Key, ds ...Domain) (*wirepb.Token, error) {
	if len(encoded) == 0 {
		return nil, nil
	}
	token, err := VerifyToken(encoded, network, time.Now(), ds...)
	if err != nil || token.Kind != TokenShare || token.Grantee != grantee || token.NodeKey != node {
		return nil, ErrRefused
	}
	var wire wirepb.Token
	if strictpb.Unmarshal(encoded, &wire) != nil {
		return nil, ErrRefused
	}
	return &wire, nil
}

func dialGuestPath(ctx context.Context, path msgPath, cfg Config, network NetworkID, node Key, share *wirepb.Token, relayed bool, origin ...string) (*Conn, error) {
	hs, err := dialGuestHandshake(ctx, path, cfg, network, node, share)
	if err != nil {
		return nil, err
	}
	via, second := "", ""
	if len(origin) == 2 {
		via, second = origin[0], origin[1]
	}
	setup := []func(*Conn, *mux.Config){withOrigin(via, second), func(c *Conn, mc *mux.Config) { c.mode = cfg.Compression; cfg.observeConn(c, mc) }}
	if share != nil {
		setup = append(setup, withGuestExtensions(cfg.Limits.ExtensionStreams))
	}
	c := newConn(path, hs, Peer{Key: node, Forwarded: relayed, Relayed: relayed}, true, cfg.Limits, nil, setup...)
	c.domain = cfg.Domain
	c.guestLink = true
	c.guestGrantee = guestGrantee(cfg)
	c.guestServingNetwork = network
	if share != nil && cfg.Roster != nil && pushRevocations.Load() {
		c.pusher = startGuestPusher(c, cfg.Roster)
	}
	return c, nil
}
