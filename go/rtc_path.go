package keywire

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/pion/datachannel"
	"github.com/pion/webrtc/v4"
)

// rtcAPI answers with detached, write-blocking data channels that carry a
// whole wire message each.
var rtcAPI = sync.OnceValue(func() *webrtc.API { return newRTCAPI(false) })
var rtcLoopbackAPI = sync.OnceValue(func() *webrtc.API { return newRTCAPI(true) })

func newRTCAPI(loopback bool) *webrtc.API {
	var s webrtc.SettingEngine
	s.SetIncludeLoopbackCandidate(loopback)
	s.DetachDataChannels()
	s.EnableDataChannelBlockWrite(true)
	s.SetSCTPMaxMessageSize(maxWireMessage)
	s.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4, webrtc.NetworkTypeUDP6})
	// Checks go on for most of the setup, not the default second and a half:
	// across two NATs the first ones are dropped until both sides have sent.
	s.SetICEMaxBindingRequests(rtcBindingRequests)
	// A link-local address names no one beyond its own link, and checks
	// between it and a peer's routable one can succeed only one way, which
	// holds a nomination that never completes.
	s.SetIPFilter(func(ip net.IP) bool { return !ip.IsLinkLocalUnicast() })
	return webrtc.NewAPI(webrtc.WithSettingEngine(s))
}

func (n *Network) rtcAPI() *webrtc.API {
	if n.cfg.RTCIncludeLoopback {
		return rtcLoopbackAPI()
	}
	return rtcAPI()
}

// rtcPath carries one wire message per data channel message. Closing it
// closes its peer connection.
type rtcPath struct {
	pc *webrtc.PeerConnection
	dc datachannel.ReadWriteCloser
	// release removes the router's mapping to the path, if any.
	release func()
	writeMu sync.Mutex
	close   sync.Once
}

func (p *rtcPath) ReadInto(ctx context.Context, buf []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		_ = p.Close()
		return nil, err
	}
	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() { _ = p.Close() })
		defer stop()
	}
	if cap(buf) < maxWireMessage {
		buf = make([]byte, maxWireMessage)
	}
	n, text, err := p.dc.ReadDataChannel(buf[:maxWireMessage])
	if err == nil && text {
		err = errors.New("keywire: text message")
	}
	if err != nil {
		_ = p.Close()
		return nil, err
	}
	return buf[:n], nil
}

func (p *rtcPath) Write(ctx context.Context, b []byte) error {
	if err := ctx.Err(); err != nil {
		_ = p.Close()
		return err
	}
	if len(b) > maxWireMessage {
		_ = p.Close()
		return errors.New("keywire: message exceeds limit")
	}
	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() { _ = p.Close() })
		defer stop()
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if _, err := p.dc.Write(b); err != nil {
		_ = p.Close()
		return err
	}
	return nil
}

func (p *rtcPath) Close() error {
	p.close.Do(func() {
		_ = p.dc.Close()
		_ = p.pc.Close()
		p.release()
	})
	return nil
}
