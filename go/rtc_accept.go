package keywire

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/observe"
	"github.com/pion/webrtc/v4"
)

const (
	// rtcService takes a device's offer of a peer-to-peer path over a
	// connection it already has.
	rtcService = 7
	// rtcSetups bounds the paths being set up at once on a Node.
	rtcSetups       = 16
	rtcSetupTimeout = 15 * time.Second
	// rtcGatherWait bounds how long an answer waits for its candidates.
	rtcGatherWait = 2 * time.Second
	// rtcGatherAfterReflexive is how long other STUN servers are waited for
	// once one has answered.
	rtcGatherAfterReflexive = 250 * time.Millisecond
	// rtcBindingRequests, one each 200 ms, check a pair for ten seconds.
	rtcBindingRequests = 50
	maxSDP             = 16 << 10
)

// registerRTC answers an admitted device's offer with a data channel on
// which it then dials this Node as on any other path, one offer at a time.
func (n *Network) registerRTC(c *Conn) {
	var busy atomic.Bool
	c.registerService(rtcService, func(st *mux.Stream) {
		if _, _, ok := n.cfg.Roster.Admit(c.peer.Key); !ok {
			if n.cfg.Observer != nil {
				n.refuseRTCObserved(c, st, observe.ClassRefused)
			} else {
				st.Reset(CodeCancel)
			}
			return
		}
		if !busy.CompareAndSwap(false, true) {
			if n.cfg.Observer != nil {
				n.refuseRTCObserved(c, st, observe.ClassBusy)
			} else {
				st.Reset(CodeCancel)
			}
			return
		}
		if n.rtcSetups.Add(1) > rtcSetups {
			if n.cfg.Observer != nil {
				n.limitObserved("rtc_setups", c.peer.Key)
			}
			n.rtcSetups.Add(-1)
			busy.Store(false)
			if n.cfg.Observer != nil {
				n.refuseRTCObserved(c, st, observe.ClassBusy)
			} else {
				st.Reset(CodeCancel)
			}
			return
		}
		go n.serveRTC(c, st, &busy)
	})
}

func (n *Network) serveRTC(signaling *Conn, st *mux.Stream, busy *atomic.Bool) {
	ctx := context.Background()
	var observation *rtcObservation
	var failure error
	if n.cfg.Observer != nil {
		var end observe.EndFunc
		ctx, end = n.startObserved(ctx, observe.Op{Name: "keywire.rtc", Root: true, Attrs: []observe.Attr{observe.S("peer", signaling.peer.Key.String()), observe.S("conn", signaling.connAttr()), observe.MS("side", "answer")}})
		observation = &rtcObservation{stage: "channel"}
		defer func() { e := n.rtcEnd(ctx, failure); e.Attrs = append(e.Attrs, observation.attrs()...); end(e) }()
	}
	defer func() { n.rtcSetups.Add(-1); busy.Store(false) }()
	ctx, cancel := context.WithTimeout(ctx, rtcSetupTimeout)
	defer cancel()
	go func() {
		select {
		case <-n.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	signal := newFramedStream(st)
	offer, err := signal.ReadInto(ctx, nil)
	if err != nil || len(offer) > maxSDP {
		failure = err
		if ctx.Err() != nil {
			failure = ctx.Err()
		}
		if failure == nil {
			failure = errRTCDescription
		}
		_ = signal.Close()
		return
	}
	path, err := answerRTCObserved(ctx, signal, string(offer), n.stunServers(), n.portmap, observation)
	_ = signal.Close()
	if err != nil {
		failure = err
		if ctx.Err() != nil {
			failure = ctx.Err()
		}
		return
	}
	select {
	case n.pending <- struct{}{}:
	default:
		failure = ErrBusy
		if n.cfg.Observer != nil {
			n.limitObserved("PendingHandshakes", signaling.peer.Key)
		}
		_ = path.Close()
		return
	}
	if observation != nil {
		observation.stage = "handshake"
	}
	if n.rtcHandshakeObserved(ctx, path, signaling.Peer().Key, observation) == nil {
		failure = ErrRefused
		if observation != nil {
			failure = observation.failure
		}
	}
	<-n.pending
}

func (n *Network) rtcHandshakeObserved(ctx context.Context, path *rtcPath, offered Key, o *rtcObservation) (result *Conn) {
	var failure error
	if o != nil {
		defer func() {
			o.failure = failure
			if result == nil && failure == nil {
				o.failure = ErrRefused
			}
		}()
	}
	if n.cfg.Observer != nil {
		var end observe.EndFunc
		ctx, end = n.startObserved(ctx, observe.Op{Name: "keywire.accept", Attrs: []observe.Attr{observe.MS("route", "direct"), observe.MS("transport", "webrtc"), observe.S("peer", offered.String())}})
		defer func() {
			e := n.acceptEnd(ctx, failure)
			if result == nil && failure == nil {
				e.Class = observe.ClassRefused
			}
			end(e)
		}()
	}

	ctx, cancel := context.WithTimeout(ctx, n.cfg.Limits.HandshakeTimeout)
	defer cancel()
	first, err := path.ReadInto(ctx, nil)
	if err != nil || len(first) < headerSize || first[0] != wireVersion || first[1] != patternIK {
		failure = err
		if ctx.Err() != nil {
			failure = ctx.Err()
		}
		if failure == nil {
			failure = mux.ErrProtocol
		}
		_ = path.Close()
		return nil
	}
	hs, peer, err := acceptIK(ctx, path, n.cfg, first[headerSize:])
	if err != nil || peer.Key != offered || peer.Role == RoleGuest {
		failure = err
		if ctx.Err() != nil {
			failure = ctx.Err()
		}
		if failure == nil {
			failure = ErrRefused
		}
		_ = path.Close()
		return nil
	}
	return n.track(n.acceptedConn(path, hs, peer), true)
}

// stunServers are those of the relays this Node registers at.
func (n *Network) stunServers() []webrtc.ICEServer {
	return stunServers(stunAddrs(n.relayURLs(), n.cfg.STUN))
}

func answerRTCObserved(ctx context.Context, signal msgPath, offer string, ice []webrtc.ICEServer, ports *portMapper, o *rtcObservation) (*rtcPath, error) {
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
	if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: offer}); err != nil {
		return fail(err)
	}
	answer, err := pc.CreateAnswer(nil)
	if err != nil {
		return fail(err)
	}
	if o != nil {
		o.pc = pc
		o.stage = "gather"
	}
	if err := gather(ctx, pc, answer); err != nil {
		return fail(err)
	}
	sdp, release := ports.mapPath(ctx, pc.LocalDescription().SDP)
	if o != nil {
		o.mapped = sdp != pc.LocalDescription().SDP
		o.stage = "ice"
	}
	if err := signal.Write(ctx, []byte(sdp)); err != nil {
		release()
		return fail(err)
	}
	return rtcOpenedObserved(ctx, pc, dc, opened, release, o)
}
