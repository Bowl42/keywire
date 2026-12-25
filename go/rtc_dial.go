package keywire

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"time"

	"github.com/openvandra/keywire/go/observe"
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
func (n *Network) dialRTC(ctx context.Context, via *Conn) (result *Conn, resultErr error) {
	var observation *rtcObservation
	var contextErr error
	if n.cfg.Observer != nil {
		var dialEnd, end observe.EndFunc
		ctx, dialEnd = n.startObserved(ctx, observe.Op{Name: "keywire.dial", Attrs: []observe.Attr{observe.S("peer", via.peer.Key.String()), observe.MS("route", "direct"), observe.MS("transport", "webrtc"), observe.S("via", via.peer.Key.String())}})
		defer func() {
			reported := resultErr
			if resultErr != nil && contextErr != nil {
				reported = contextErr
			}
			e := n.endObserved(ctx, reported)
			stage := "transport"
			if observation.stage == "handshake" {
				stage = "handshake"
			}
			if result != nil {
				stage = "admission"
			}
			e.Attrs = append(e.Attrs, observe.MS("stage", stage))
			dialEnd(e)
		}()
		ctx, end = n.startObserved(ctx, observe.Op{Name: "keywire.rtc", Attrs: []observe.Attr{observe.S("peer", via.peer.Key.String()), observe.MS("side", "offer")}})
		observation = &rtcObservation{stage: "channel"}
		defer func() {
			reported := resultErr
			if resultErr != nil && contextErr != nil {
				reported = contextErr
			}
			e := n.rtcEnd(ctx, reported)
			e.Attrs = append(e.Attrs, observation.attrs()...)
			end(e)
		}()
	}

	ctx, cancel := context.WithTimeout(ctx, rtcSetupTimeout)
	defer cancel()
	if observation != nil {
		defer func() { contextErr = ctx.Err() }()
	}
	remote := via.Peer().Key
	st, err := via.openServiceStream(ctx, rtcService)
	if err != nil {
		return nil, err
	}
	signal := newFramedStream(st)
	path, err := offerRTCObserved(ctx, signal, n.stunServers(), n.portmap, observation)
	_ = signal.Close()
	if err != nil {
		return nil, err
	}
	if observation != nil {
		observation.stage = "handshake"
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
	return offerRTCObserved(ctx, signal, ice, ports, nil)
}
func offerRTCObserved(ctx context.Context, signal msgPath, ice []webrtc.ICEServer, ports *portMapper, o *rtcObservation) (*rtcPath, error) {
	pc, err := rtcAPI().NewPeerConnection(webrtc.Configuration{ICEServers: ice})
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
	if o != nil {
		o.pc = pc
		o.stage = "gather"
	}
	if err := gather(ctx, pc, offer); err != nil {
		return fail(err)
	}
	sdp, release := ports.mapPath(ctx, pc.LocalDescription().SDP)
	if o != nil {
		o.mapped = sdp != pc.LocalDescription().SDP
		o.stage = "ice"
	}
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
	return rtcOpenedObserved(ctx, pc, dc, opened, release, o)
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

func rtcOpenedObserved(ctx context.Context, pc *webrtc.PeerConnection, dc *webrtc.DataChannel, opened <-chan struct{}, release func(), o *rtcObservation) (*rtcPath, error) {
	select {
	case <-opened:
	case <-ctx.Done():
		release()
		_ = pc.Close()
		return nil, ctx.Err()
	}
	if o != nil {
		o.stage = "channel"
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
