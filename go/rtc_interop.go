//go:build keywire_interop

package keywire

import (
	"context"
	"errors"

	"github.com/pion/datachannel"
	"github.com/pion/webrtc/v4"
)

// InteropRTC attaches an already negotiated channel to the normal connection protocol.
// It is available only to interoperability test helpers.
func (n *Network) InteropRTC(ctx context.Context, pc *webrtc.PeerConnection, dc datachannel.ReadWriteCloser, dial bool, remote Key) (*Conn, error) {
	path := &rtcPath{pc: pc, dc: dc, release: func() {}}
	if dial {
		hs, err := dialHandshake(ctx, path, n.cfg.App, n.cfg.Network, n.cfg.Keypair, remote, n.cfg.Roster.Credentials(n.cfg.Keypair.Public), n.cfg.features())
		if err != nil {
			_ = path.Close()
			return nil, err
		}
		conn := n.track(newConn(path, hs, n.cfg.Roster.peer(remote), true, n.cfg.Limits, n.cfg.Roster, n.setupConn), false)
		if conn == nil {
			return nil, ErrClosed
		}
		return conn, nil
	}
	first, err := path.ReadInto(ctx, nil)
	if err != nil {
		return nil, err
	}
	if len(first) < headerSize || first[0] != wireVersion || first[1] != patternIK {
		_ = path.Close()
		return nil, errors.New("invalid handshake header")
	}
	hs, peer, err := acceptIK(ctx, path, n.cfg, first[headerSize:])
	if err != nil {
		_ = path.Close()
		return nil, err
	}
	if peer.Key != remote || peer.Role == RoleGuest {
		_ = path.Close()
		return nil, errors.New("unexpected peer")
	}
	conn := n.track(n.acceptedConn(path, hs, peer), true)
	if conn == nil {
		return nil, ErrClosed
	}
	return conn, nil
}
