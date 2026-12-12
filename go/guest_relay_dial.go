package keywire

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"time"

	"github.com/Bowl42/keywire/go/dialpolicy"
	"github.com/Bowl42/keywire/go/internal/domain"
	"github.com/Bowl42/keywire/go/internal/strictpb"
	"github.com/Bowl42/keywire/go/internal/wirepb"
	"github.com/Bowl42/keywire/go/internal/wspath"
)

// DialGuestRelay is DialGuest through the relay at url, for a guest that
// cannot reach the Node itself: token is a share, or an invite with its
// private key inviteKey, which the relay checks before it forwards. The
// connection is end to end with the Node, which the token names.
func (n *Network) DialGuestRelay(ctx context.Context, url string, s NetworkID, node Key, token []byte, inviteKey ed25519.PrivateKey) (*Conn, error) {
	c, err := dialGuestRelay(ctx, url, s, node, token, inviteKey, n.cfg)
	if err != nil {
		return nil, err
	}
	if c = n.track(c, false); c == nil {
		return nil, ErrClosed
	}
	if c.pusher != nil {
		c.pusher.notify()
	}
	return c, nil
}

// DialAnonymousRelay is DialGuestRelay for a device of no Network, as
// DialAnonymous.
func DialAnonymousRelay(ctx context.Context, app, url string, s NetworkID, node Key, static Keypair, token []byte, inviteKey ed25519.PrivateKey, ds ...Domain) (*Conn, error) {
	return dialGuestRelay(ctx, url, s, node, token, inviteKey, Config{Domain: domain.Choose(ds), App: app, Keypair: static, Limits: DefaultLimits()})
}

func dialGuestRelay(ctx context.Context, url string, s NetworkID, node Key, token []byte, inviteKey ed25519.PrivateKey, cfg Config) (*Conn, error) {
	if !ValidApp(cfg.App) {
		return nil, errors.New("keywire: the application must be 1 to 64 bytes of a-z, 0-9, ., - or _")
	}
	if err := checkURL(url); err != nil {
		return nil, err
	}
	t, err := VerifyToken(token, s, time.Now(), cfg.Domain)
	if err != nil || t.NodeKey != node {
		return nil, ErrRefused
	}
	switch t.Kind {
	case TokenShare:
		if t.Grantee != guestGrantee(cfg) || len(inviteKey) != 0 {
			return nil, ErrRefused
		}
	case TokenInvite:
		if len(inviteKey) != ed25519.PrivateKeySize || !bytes.Equal(inviteKey[32:], t.InviteKey) {
			return nil, ErrRefused
		}
	default:
		return nil, ErrRefused
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.Limits.HandshakeTimeout)
	defer cancel()
	var wire wirepb.Token
	if err := strictpb.Unmarshal(token, &wire); err != nil {
		return nil, err
	}
	at, err := relayNetworkURL(url, s)
	if err != nil {
		return nil, err
	}
	ws, err := wspath.Dial(dialpolicy.WithPolicy(ctx, cfg.DialPolicy), at, maxRelayMessage)
	if err != nil {
		return nil, err
	}
	return dialGuestRelayPath(ctx, ws, cfg, s, node, &wire, t, inviteKey, url)
}

func dialGuestRelayPath(ctx context.Context, path msgPath, cfg Config, s NetworkID, node Key, wire *wirepb.Token, t Token, inviteKey ed25519.PrivateKey, origin ...string) (*Conn, error) {
	hs, err := dialGuestRelayHandshake(ctx, path, cfg, s, wire, inviteKey)
	if err != nil {
		_ = path.Close()
		return nil, err
	}
	via := newConn(path, hs, Peer{}, true, cfg.Limits, nil)
	success := false
	defer func() {
		if !success {
			_ = via.Close()
		}
	}()
	st, err := via.openServiceStream(ctx, 2)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { st.Reset(CodeCancel) })
	defer stop()
	if _, err := st.Write(t.Node[:]); err != nil {
		return nil, err
	}
	var status [1]byte
	if _, err := io.ReadFull(st, status[:]); err != nil {
		return nil, err
	}
	if err := forwardError(status[0], t.Node); err != nil {
		return nil, err
	}
	var share *wirepb.Token
	if t.Kind == TokenShare {
		share = wire
	}
	// It carries a whole connection.
	st.Keep()
	url := ""
	if len(origin) > 0 {
		url = origin[0]
	}
	c, err := dialGuestPath(ctx, newFramedStream(st), cfg, s, node, share, true, url, "")
	if err != nil {
		return nil, err
	}
	if !stop() || ctx.Err() != nil {
		_ = c.Close()
		return nil, ctx.Err()
	}
	success = true
	go func() {
		select {
		case <-c.Done():
		case <-via.Done():
			_ = c.Close()
		}
		_ = via.Close()
	}()
	return c, nil
}
