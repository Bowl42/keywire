package keywire

import "testing"

func TestRelayForwardedStreamRoute(t *testing.T) {
	_, f, via, _ := relayFixture(t, RelayConfig{})
	const origin = "ws://relay.example/"
	via.via = origin
	c, err := f.client.net.dialVia(testCtx(t), via, f.b.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := acceptFrom(testCtx(t), f.b.net, f.client.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.OpenStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	in, err := peer.acceptStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	want := StreamRoute{ConnID: c.ID(), MuxID: out.MuxID(), Kind: "relayed", Via: origin}
	if out.Route() != want {
		t.Fatal("wrong dialed relay route", out.Route())
	}
	if r := in.Route(); r.Kind != "relayed" || r.Via != "" || r.Second != "" || r.ConnID != peer.ID() {
		t.Fatal("inbound relay route exposes an origin", r)
	}
	_ = via.Close()
	waitForwardClosed(t, c, peer)
	if out.Route() != want {
		t.Fatal("route changed after the carrier closed")
	}
}
