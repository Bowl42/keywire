package keywire

import (
	"context"
	"errors"
	"io"

	"github.com/openvandra/keywire/go/dialpolicy"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"github.com/openvandra/keywire/go/internal/wspath"
)

// PairRelay is Pair through the relay at url, to the Node node with static
// key remote, for a device that cannot reach the Node itself. The relay
// takes the session only to reach node's pairing, and the session uses a
// fresh key of its own, so the relay never learns this device's key.
//
// As with Pair, the credentials are applied to the Network's roster and
// the connection stays for OpenStream, until the relay ends the pairing
// session after its pairing lifetime; the Network then reaches the Node
// as the device it admitted, as it reaches any other.
func (n *Network) PairRelay(ctx context.Context, url string, node NodeID, remote Key, secret []byte, req PairRequest, code func(string)) ([][]byte, error) {
	if err := checkURL(url); err != nil {
		return nil, err
	}
	if node == (NodeID{}) {
		return nil, errors.New("keywire: the Node id must not be zero")
	}
	if err := checkPairSigner(req, n.cfg.Signer); err != nil {
		return nil, err
	}
	at, err := relayNetworkURL(url, n.cfg.Network)
	if err != nil {
		return nil, err
	}
	session, err := GenerateKeypair()
	if err != nil {
		return nil, err
	}
	wait, stopWait := context.WithTimeout(ctx, n.cfg.Limits.PairTimeout)
	defer stopWait()
	ctx, cancel := context.WithTimeout(ctx, n.cfg.Limits.HandshakeTimeout)
	defer cancel()
	ws, err := wspath.Dial(dialpolicy.WithPolicy(ctx, n.cfg.DialPolicy), at, maxRelayMessage)
	if err != nil {
		return nil, err
	}
	hello := &wirepb.RelayHello{PairNode: node[:], Knock: secret == nil}
	hs, err := dialRelayHello(ctx, ws, Config{App: n.cfg.App, Keypair: session}, n.cfg.Network, func([]byte) *wirepb.RelayHello { return hello })
	if err != nil {
		_ = ws.Close()
		return nil, err
	}
	via := newConn(ws, hs, Peer{Key: Key(hs.RemoteStatic())}, true, n.cfg.Limits, nil)
	success := false
	defer func() {
		if !success {
			_ = via.Close()
		}
	}()
	path, err := forwardPairing(ctx, via, node)
	if err != nil {
		return nil, err
	}
	req.features = n.cfg.features()
	phs, credentials, err := pairHandshake(ctx, wait, path, n.cfg.App, n.cfg.Network, n.cfg.Keypair, n.cfg.Signer, remote, secret, req, code, n.cfg.Limits.PairIdle/3, n.cfg.Domain)
	if err == nil {
		err = n.applyCredentials(credentials)
	}
	if err != nil {
		return nil, err
	}
	peer := n.cfg.Roster.peer(remote)
	peer.Forwarded, peer.Relayed = true, true
	c := newConn(path, phs, peer, true, n.cfg.Limits, n.cfg.Roster, n.setupConn)
	c.via = url
	if c = n.track(c, false); c == nil {
		return nil, ErrClosed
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
	return credentials, nil
}

// forwardPairing asks the relay, through via, for a stream to node.
func forwardPairing(ctx context.Context, via *Conn, node NodeID) (msgPath, error) {
	st, err := via.openServiceStream(ctx, 2)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { st.Reset(CodeCancel) })
	defer stop()
	if _, err := st.Write(node[:]); err != nil {
		return nil, err
	}
	var status [1]byte
	if _, err := io.ReadFull(st, status[:]); err != nil {
		return nil, err
	}
	if err := forwardError(status[0], node); err != nil {
		return nil, err
	}
	if !stop() {
		return nil, ctx.Err()
	}
	return newFramedStream(st), nil
}
