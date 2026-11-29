package keywire

import (
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/webrtc/v4"
)

func stunRelay(t *testing.T) net.Addr {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- ServeSTUN(conn) }()
	t.Cleanup(func() {
		_ = conn.Close()
		if err := <-done; err != nil {
			t.Errorf("serving STUN: %v", err)
		}
	})
	return conn.LocalAddr()
}

// A device asking the Relay its address beyond its NAT is told the one it
// asked from; anything else is not answered.
func TestSTUNAnswersABindingRequestWithItsSender(t *testing.T) {
	relay := stunRelay(t)
	device, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = device.Close() }()
	send := func(b []byte) {
		if _, err := device.WriteTo(b, relay); err != nil {
			t.Fatal(err)
		}
	}
	indication := stun.MustBuild(stun.TransactionID, stun.NewType(stun.MethodBinding, stun.ClassIndication))
	send(indication.Raw)
	send([]byte("not stun at all, but long enough to look at"))
	req := stun.MustBuild(stun.TransactionID, stun.BindingRequest, stun.Fingerprint)
	send(req.Raw)

	buf := make([]byte, 1500)
	_ = device.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := device.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	res := &stun.Message{Raw: buf[:n]}
	if err := res.Decode(); err != nil {
		t.Fatal(err)
	}
	if res.Type != stun.BindingSuccess || res.TransactionID != req.TransactionID {
		t.Fatalf("answered %v for %v", res, req)
	}
	var mapped stun.XORMappedAddress
	if err := mapped.GetFrom(res); err != nil {
		t.Fatal(err)
	}
	if got, want := (&net.UDPAddr{IP: mapped.IP, Port: mapped.Port}).String(), device.LocalAddr().String(); got != want {
		t.Fatalf("told %s, asked from %s", got, want)
	}
	_ = device.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, _, err := device.ReadFrom(buf); err == nil {
		t.Fatal("answered more than the binding request")
	}
}

// A STUN server that never answers, as at a Relay behind a proxy carrying
// only TCP, must not hold up a path once another has answered.
func TestGatherDoesNotWaitOutASilentSTUNServer(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows gathers on its network's addresses only, which do not reach a server on the loopback")
	}
	live := stunRelay(t)
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	pc, err := rtcAPI().NewPeerConnection(webrtc.Configuration{
		ICEServers: stunServers([]string{live.String(), silent.LocalAddr().String()}),
	})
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
	start := time.Now()
	if err := gather(t.Context(), pc, offer); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took >= rtcGatherWait {
		t.Fatalf("gathering took %v", took)
	}
	if !strings.Contains(pc.LocalDescription().SDP, "typ srflx") {
		t.Fatalf("no reflexive candidate:\n%s", pc.LocalDescription().SDP)
	}
}
