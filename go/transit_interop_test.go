//go:build transitinterop

package keywire

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestTransitTypeScript(t *testing.T) {
	ctx := testCtx(t)
	proc := exec.CommandContext(ctx, "node", "../ts/packages/keywire/test/transit-terminal.ts")
	proc.Stderr = os.Stderr
	in, err := proc.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := proc.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = proc.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close(); _ = proc.Process.Kill(); _ = proc.Wait() }()
	reader := bufio.NewReader(out)
	var endpoint, public string
	if _, err = fmt.Fscanln(reader, &endpoint, &public); err != nil {
		t.Fatal(err)
	}
	k, err := hex.DecodeString(public)
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := GenerateKeypair()
	sa, sk, _ := ed25519.GenerateKey(nil)
	sb, bk, _ := ed25519.GenerateKey(nil)
	srv := httptest.NewUnstartedServer(nil)
	route := Corridor{Network: testNetwork, local: true, First: TransitEndpoint{URL: "ws://" + srv.Listener.Addr().String() + "/", Noise: kp.Public, Sign: [32]byte(sa), Generation: 1}, Last: TransitEndpoint{URL: endpoint, Noise: Key(k), Sign: [32]byte(sb), Generation: 2}}
	binding, manifest, err := route.TerminalManifest([32]byte(bk.Seed()), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err = json.NewEncoder(in).Encode(map[string][]byte{"network": testNetwork[:], "binding": binding, "manifest": manifest, "first": kp.Public[:]}); err != nil {
		t.Fatal(err)
	}
	if line, err := reader.ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatal(line, err)
	}
	srv.Config.Handler = relayTestServer(t, RelayConfig{Keypair: kp, Transit: &TransitSite{Route: route, SigningSeed: [32]byte(sk.Seed())}})
	srv.Start()
	defer srv.Close()
	f := newForwardFixture(t, nil)
	start := func(d *device) *Network {
		n, err := New(Config{Network: testNetwork, App: testApp, Keypair: d.kp, Roster: d.net.cfg.Roster, Transit: &route, Passive: true, Relays: func() []string { return []string{route.First.URL, route.Last.URL} }, PathRTT: PathRTT{Managed: true}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		waitFor(t, "site", func() bool { return relayConn(n, endpoint) != nil && relayConn(n, route.First.URL) != nil })
		return n
	}
	a, b := start(f.a), start(f.b)
	defer func() { _ = a.Close(); _ = b.Close() }()
	key := f.b.kp.Public
	node, _ := a.cfg.Roster.NodeOf(key)
	primary, err := a.dialRelayed(ctx, route.First.URL, node)
	if err != nil {
		t.Fatal(err)
	}
	a.pathUsed(key)
	waitFor(t, "registration", func() bool { return b.registerCircuit(ctx, relayConn(b, endpoint), route) })
	if err = a.ProbeTransit(ctx, key); err != nil {
		t.Fatal(err)
	}
	for _, p := range a.RelayCandidates(key) {
		if p.Second != "" && !a.PreferRelay(key, primary.id, p.ID, time.Now().Add(time.Minute)) {
			t.Fatal("lease")
		}
	}
	if a.primary(key).second != endpoint {
		t.Fatal("trial missing")
	}
	s, err := a.OpenStream(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("hello"), 100000)
	done := make(chan error, 1)
	go func() { _, e := s.Write(payload); done <- e }()
	dst, err := b.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err = io.ReadFull(dst, buf); err != nil || !bytes.Equal(buf, payload) {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}
