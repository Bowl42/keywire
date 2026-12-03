package keywire

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"
)

func TestRTCLoopbackCandidate(t *testing.T) {
	network := &Network{cfg: Config{RTCIncludeLoopback: true}}
	if network.rtcAPI() == (&Network{}).rtcAPI() {
		t.Fatal("loopback configuration must select its own ICE settings")
	}
	pc, err := network.rtcAPI().NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	if _, _, err := rtcChannel(pc); err != nil {
		t.Fatal(err)
	}
	offer, err := pc.CreateOffer(nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := gather(ctx, pc, offer); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pc.LocalDescription().SDP, " 127.0.0.1 ") {
		t.Fatal("loopback ICE candidate missing")
	}
}
