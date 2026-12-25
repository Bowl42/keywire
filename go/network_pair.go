package keywire

import (
	"context"
	"fmt"

	"github.com/openvandra/keywire/go/dialpolicy"
	"github.com/openvandra/keywire/go/internal/wspath"
)

// Pair pairs this device with the device with static key remote at the
// WebSocket url, using an invite's secret, and returns the credentials:
// the roster records that admit this device from then on. A nil secret
// knocks instead, for a device that takes knocks to let in once a person
// there compares the code. code, if set, is told the pairing code to show
// while the device decides, which takes up to Limits.PairTimeout.
//
// Pair applies the credentials to the Network's roster, so this Network is
// the paired device at once: the connection the pairing made stays as an
// ordinary connection to remote, which OpenStream(ctx, remote) uses, and
// the roster syncs over it as over any other (SyncRoster waits for that).
func (n *Network) Pair(ctx context.Context, url string, remote Key, secret []byte, req PairRequest, code func(string)) ([][]byte, error) {
	if err := checkURL(url); err != nil {
		return nil, err
	}
	if err := checkPairSigner(req, n.cfg.Signer); err != nil {
		return nil, err
	}
	wait, stop := context.WithTimeout(ctx, n.cfg.Limits.PairTimeout)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, n.cfg.Limits.HandshakeTimeout)
	defer cancel()
	ws, err := wspath.Dial(dialpolicy.WithPolicy(ctx, n.cfg.DialPolicy), url, maxWireMessage)
	if err != nil {
		return nil, err
	}
	req.features = n.cfg.features()
	hs, credentials, err := pairHandshake(ctx, wait, ws, n.cfg.App, n.cfg.Network, n.cfg.Keypair, n.cfg.Signer, remote, secret, req, code, n.cfg.Limits.PairIdle/3, n.cfg.Domain)
	if err == nil {
		err = n.applyCredentials(credentials)
	}
	if err != nil {
		_ = ws.Close()
		return nil, err
	}
	if n.track(newConn(ws, hs, n.cfg.Roster.peer(remote), true, n.cfg.Limits, n.cfg.Roster, n.setupConn), false) == nil {
		return nil, ErrClosed
	}
	return credentials, nil
}

// applyCredentials applies the credentials a pairing gave to the Network's
// roster. The pairing checked that they hold and admit this device.
func (n *Network) applyCredentials(credentials [][]byte) error {
	if _, err := n.cfg.Roster.Apply(credentials); err != nil {
		return fmt.Errorf("keywire: applying the pairing's credentials: %w", err)
	}
	return nil
}
