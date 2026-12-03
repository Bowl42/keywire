package keywire

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/Bowl42/keywire/go/internal/mux"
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
		if _, _, ok := n.cfg.Roster.Admit(c.Peer().Key); !ok || !busy.CompareAndSwap(false, true) {
			st.Reset(CodeCancel)
			return
		}
		if n.rtcSetups.Add(1) > rtcSetups {
			n.rtcSetups.Add(-1)
			busy.Store(false)
			st.Reset(CodeCancel)
			return
		}
		go func() {
			defer func() { n.rtcSetups.Add(-1); busy.Store(false) }()
			n.serveRTC(c, st)
		}()
	})
}

func (n *Network) serveRTC(signaling *Conn, st *mux.Stream) {
	ctx, cancel := context.WithTimeout(context.Background(), rtcSetupTimeout)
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
		_ = signal.Close()
		return
	}
	path, err := answerRTC(ctx, signal, string(offer), n.stunServers(), n.portmap, n.rtcAPI())
	_ = signal.Close()
	if err != nil {
		return
	}
	select {
	case n.pending <- struct{}{}:
	default:
		_ = path.Close()
		return
	}
	n.rtcHandshake(ctx, path, signaling.Peer().Key)
	<-n.pending
}

// rtcHandshake admits on path only the device that offered it.
func (n *Network) rtcHandshake(ctx context.Context, path *rtcPath, offered Key) *Conn {
	ctx, cancel := context.WithTimeout(ctx, n.cfg.Limits.HandshakeTimeout)
	defer cancel()
	first, err := path.ReadInto(ctx, nil)
	if err != nil || len(first) < headerSize || first[0] != wireVersion || first[1] != patternIK {
		_ = path.Close()
		return nil
	}
	hs, peer, err := acceptIK(ctx, path, n.cfg, first[headerSize:])
	if err != nil || peer.Key != offered || peer.Role == RoleGuest {
		_ = path.Close()
		return nil
	}
	return n.track(n.acceptedConn(path, hs, peer), true)
}

// stunServers are those of the relays this Node registers at.
func (n *Network) stunServers() []webrtc.ICEServer {
	return stunServers(stunAddrs(n.relayURLs(), n.cfg.STUN))
}

func answerRTC(ctx context.Context, signal msgPath, offer string, ice []webrtc.ICEServer, ports *portMapper, api *webrtc.API) (*rtcPath, error) {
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
	if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: offer}); err != nil {
		return fail(err)
	}
	answer, err := pc.CreateAnswer(nil)
	if err != nil {
		return fail(err)
	}
	if err := gather(ctx, pc, answer); err != nil {
		return fail(err)
	}
	sdp, release := ports.mapPath(ctx, pc.LocalDescription().SDP)
	if err := signal.Write(ctx, []byte(sdp)); err != nil {
		release()
		return fail(err)
	}
	return rtcOpened(ctx, pc, dc, opened, release)
}
