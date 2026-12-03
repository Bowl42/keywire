package keywire

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"time"

	"github.com/pion/webrtc/v4"
)

var errRTCDescription = errors.New("keywire: session description too large")

// offersRTC says whether this device offers the peer-to-peer path to
// remote, so that the two do not both offer at once: a device that is no
// Node offers to a Node, and of two Nodes, or two devices neither a Node,
// the one with the lower key.
func (n *Network) offersRTC(remote Key) bool {
	role, _, _ := n.cfg.Roster.Admit(remote)
	if self, peer := n.isOwner(), role == RoleOwner; self != peer {
		return peer
	}
	return bytes.Compare(n.cfg.Keypair.Public[:], remote[:]) < 0
}

// dialRTC connects peer to peer to the device at the other end of via,
// which carries the offer and answer, and dials it there as on any other
// path.
func (n *Network) dialRTC(ctx context.Context, via *Conn) (*Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, rtcSetupTimeout)
	defer cancel()
	remote := via.Peer().Key
	st, err := via.openServiceStream(ctx, rtcService)
	if err != nil {
		return nil, err
	}
	signal := newFramedStream(st)
	path, err := offerRTCWithAPI(ctx, signal, n.stunServers(), n.portmap, n.rtcAPI())
	_ = signal.Close()
	if err != nil {
		return nil, err
	}
	hs, err := dialHandshake(ctx, path, n.cfg.App, n.cfg.Network, n.cfg.Keypair, remote, n.cfg.Roster.Credentials(n.cfg.Keypair.Public), n.cfg.features())
	if err != nil {
		_ = path.Close()
		return nil, err
	}
	c := n.track(newConn(path, hs, n.cfg.Roster.peer(remote), true, n.cfg.Limits, n.cfg.Roster, n.setupConn), false)
	if c == nil {
		return nil, ErrClosed
	}
	return c, nil
}

// offerRTC offers a data channel over signal and returns it once open.
func offerRTC(ctx context.Context, signal msgPath, ice []webrtc.ICEServer, ports *portMapper) (*rtcPath, error) {
	return offerRTCWithAPI(ctx, signal, ice, ports, rtcAPI())
}

func offerRTCWithAPI(ctx context.Context, signal msgPath, ice []webrtc.ICEServer, ports *portMapper, api *webrtc.API) (*rtcPath, error) {
	pc, err := api.NewPeerConnection(webrtc.Configuration{ICEServers: ice})
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*rtcPath, error) {
		_ = pc.Close()
		return nil, err
	}
	dc, opened, err := rtcChannel(pc)
	if err != nil {
		return fail(err)
	}
	offer, err := pc.CreateOffer(nil)
	if err != nil {
		return fail(err)
	}
	if err := gather(ctx, pc, offer); err != nil {
		return fail(err)
	}
	sdp, release := ports.mapPath(ctx, pc.LocalDescription().SDP)
	fail = func(err error) (*rtcPath, error) {
		release()
		_ = pc.Close()
		return nil, err
	}
	if err := signal.Write(ctx, []byte(sdp)); err != nil {
		return fail(err)
	}
	answer, err := signal.ReadInto(ctx, nil)
	if err != nil {
		return fail(err)
	}
	if len(answer) > maxSDP {
		return fail(errRTCDescription)
	}
	if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: string(answer)}); err != nil {
		return fail(err)
	}
	return rtcOpened(ctx, pc, dc, opened, release)
}

// rtcChannel adds the one data channel both ends agree on to pc.
func rtcChannel(pc *webrtc.PeerConnection) (*webrtc.DataChannel, <-chan struct{}, error) {
	negotiated, id := true, uint16(0)
	dc, err := pc.CreateDataChannel("keywire", &webrtc.DataChannelInit{Negotiated: &negotiated, ID: &id})
	if err != nil {
		return nil, nil, err
	}
	opened := make(chan struct{})
	dc.OnOpen(func() { close(opened) })
	return dc, opened, nil
}

// gather sets local as pc's description and waits, for a while, for its
// candidates. Once one STUN server has said where its packets come from,
// others are waited for only briefly: one that never answers, as at a
// Relay behind a proxy that carries only TCP, would hold up every path.
func gather(ctx context.Context, pc *webrtc.PeerConnection, local webrtc.SessionDescription) error {
	gathered := webrtc.GatheringCompletePromise(pc)
	reflexive := make(chan struct{})
	var once sync.Once
	pc.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c != nil && c.Typ == webrtc.ICECandidateTypeSrflx {
			once.Do(func() { close(reflexive) })
		}
	})
	if err := pc.SetLocalDescription(local); err != nil {
		return err
	}
	deadline := time.Now().Add(rtcGatherWait)
	wait := time.NewTimer(rtcGatherWait)
	defer wait.Stop()
	for {
		select {
		case <-gathered:
			return nil
		case <-wait.C:
			return nil
		case <-reflexive:
			reflexive = nil
			wait.Reset(min(time.Until(deadline), rtcGatherAfterReflexive))
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// rtcOpened waits for dc to open and returns the path it carries, which
// calls release once closed.
func rtcOpened(ctx context.Context, pc *webrtc.PeerConnection, dc *webrtc.DataChannel, opened <-chan struct{}, release func()) (*rtcPath, error) {
	select {
	case <-opened:
	case <-ctx.Done():
		release()
		_ = pc.Close()
		return nil, ctx.Err()
	}
	raw, err := dc.Detach()
	if err != nil {
		release()
		_ = pc.Close()
		return nil, err
	}
	path := &rtcPath{pc: pc, dc: raw, release: release}
	pc.OnConnectionStateChange(func(s webrtc.PeerConnectionState) {
		if s == webrtc.PeerConnectionStateFailed || s == webrtc.PeerConnectionStateClosed {
			_ = path.Close()
		}
	})
	return path, nil
}
