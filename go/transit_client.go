package keywire

import (
	"context"
	"github.com/Bowl42/keywire/go/dialpolicy"
	"github.com/Bowl42/keywire/go/internal/domain"
	"github.com/Bowl42/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"

	"time"
)

func (c Corridor) open(ctx context.Context, local Keypair, node NodeID, h *wirepb.RelayHello) (msgPath, error) {
	if proto.Size(h) > transitChunk {
		return nil, errProofTooLarge
	}
	// A verifies B before dialing it. The caller independently requires
	// B's pinned IK response inside that circuit.
	t, err := ticket(node, local.Public, h.Guest != nil)
	if err != nil {
		return nil, err
	}
	a, err := c.openLink(ctx, local, &t, false)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = a.Close() })
	defer stop()
	if err = a.prove(ctx, h); err != nil {
		_ = a.Close()
		return nil, err
	}
	b, err := linkHandshake(ctx, nestedPath{newFramedStream(a)}, c, local, transitProof, &t, true)
	if err == nil {
		err = b.prove(ctx, h)
	}
	if err != nil {
		_ = a.Close()
		return nil, err
	}
	return newFramedStream(b), nil
}

// DialAnonymousTransit establishes a fresh end-to-end guest connection
// through both sites. Only a redeemed share is eligible.
func DialAnonymousTransit(ctx context.Context, app string, route Corridor, node Key, local Keypair, share []byte, ds ...Domain) (*Conn, error) {
	cfg := Config{Domain: domain.Choose(ds), App: app, Keypair: local, Limits: DefaultLimits()}
	wire, err := guestShare(share, route.Network, guestGrantee(cfg), node, cfg.Domain)
	if err != nil || wire == nil || !ValidApp(app) {
		return nil, ErrRefused
	}
	token, err := VerifyToken(share, route.Network, time.Now(), cfg.Domain)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, transitSetup)
	defer cancel()
	path, err := route.open(ctx, local, token.Node, &wirepb.RelayHello{Guest: guestHello(cfg, wire)})
	if err != nil {
		return nil, err
	}
	conn, err := dialGuestPath(ctx, path, cfg, route.Network, node, wire, true, route.First.URL, route.Last.URL)
	if err != nil {
		_ = path.Close()
	}
	return conn, err
}

// ProbeTransit opens an alternate. Only an explicit lease can select it.
func (n *Network) ProbeTransit(ctx context.Context, key Key) error {
	r := n.cfg.Transit
	if r == nil || r.Network != n.cfg.Network {
		return ErrNotAdmitted
	}
	return n.probeSite(ctx, key, r.First.URL, true)
}

func (n *Network) dialTransit(ctx context.Context, node NodeID, key Key) error {
	ctx, cancel := context.WithTimeout(dialpolicy.WithPolicy(ctx, n.cfg.DialPolicy), transitSetup)
	defer cancel()
	cfg := n.cfg
	route := cfg.Transit
	records := cfg.Roster.Credentials(cfg.Keypair.Public)
	path, err := route.open(ctx, cfg.Keypair, node, &wirepb.RelayHello{Records: records})
	if err != nil {
		return err
	}
	hs, err := dialHandshake(ctx, path, cfg.App, cfg.Network, cfg.Keypair, key, records, cfg.features())
	if err != nil {
		_ = path.Close()
		return err
	}
	peer := cfg.Roster.peer(key)
	peer.Forwarded, peer.Relayed = true, true
	c := newConn(path, hs, peer, true, cfg.Limits, cfg.Roster, withOrigin(route.First.URL, route.Last.URL), n.setupConn)
	if n.track(c, false) == nil {
		return ErrClosed
	}
	if !n.managed(c) {
		c.sess.GoAway()
		return ErrRefused
	}
	return nil
}
