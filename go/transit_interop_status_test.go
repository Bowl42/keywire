//go:build transitinterop

package keywire

import (
	"bufio"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Bowl42/keywire/go/internal/mux"
	"github.com/Bowl42/keywire/go/internal/roster"
	"github.com/Bowl42/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

type terminalFixture struct {
	first    Keypair
	route    Corridor
	endpoint string
	f        *forwardFixture
	a, b     *Network
}

// startTerminal runs the TypeScript terminal on loopback with a Go first
// site and two Go owner Networks; forwards is the terminal's own
// forwards-per-Node limit.
func startTerminal(t *testing.T, forwards int) *terminalFixture {
	t.Helper()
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
	t.Cleanup(func() { _ = in.Close(); _ = proc.Process.Kill(); _ = proc.Wait() })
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
	if err = json.NewEncoder(in).Encode(map[string]any{"network": testNetwork[:], "binding": binding, "manifest": manifest, "first": kp.Public[:], "forwardsPerNode": forwards}); err != nil {
		t.Fatal(err)
	}
	if line, err := reader.ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatal(line, err)
	}
	srv.Config.Handler = relayTestServer(t, RelayConfig{Keypair: kp, Transit: &TransitSite{Route: route, SigningSeed: [32]byte(sk.Seed())}})
	srv.Start()
	t.Cleanup(srv.Close)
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
	return &terminalFixture{first: kp, route: route, endpoint: endpoint, f: f, a: start(f.a), b: start(f.b)}
}

func (x *terminalFixture) open(t *testing.T, hello *wirepb.RelayHello) (msgPath, error) {
	t.Helper()
	node, _ := x.a.cfg.Roster.NodeOf(x.f.b.kp.Public)
	return x.openNode(t, node, hello)
}

func (x *terminalFixture) openNode(t *testing.T, node NodeID, hello *wirepb.RelayHello) (msgPath, error) {
	t.Helper()
	return x.route.open(testCtx(t), x.a.cfg.Keypair, node, hello)
}

func (x *terminalFixture) records() *wirepb.RelayHello {
	return &wirepb.RelayHello{Records: x.a.cfg.Roster.Credentials(x.a.cfg.Keypair.Public)}
}

// A target the terminal does not hold is unreachable, and a terminal at
// its limit is busy: the Go caller reads each status instead of a reset.
func TestTransitTypeScriptStatuses(t *testing.T) {
	t.Run("unreachable", func(t *testing.T) {
		x := startTerminal(t, 0)
		// A Node the terminal holds no registration for.
		if _, err := x.openNode(t, NodeID{9, 9, 9}, x.records()); !errors.Is(err, ErrUnreachable) {
			t.Fatal(err)
		}
	})
	t.Run("busy", func(t *testing.T) {
		x := startTerminal(t, 1)
		ctx := testCtx(t)
		waitFor(t, "registration", func() bool { return x.b.registerCircuit(ctx, relayConn(x.b, x.endpoint), x.route) })
		first, err := x.open(t, x.records())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x.open(t, x.records()); !errors.Is(err, ErrBusy) {
			t.Fatal(err)
		}
		_ = first.Close()
		waitFor(t, "quota recovery", func() bool {
			p, err := x.open(t, x.records())
			if err == nil {
				_ = p.Close()
			}
			return err == nil
		})
	})
}

// paddedOwnerHello is an owner's hello whose encoded size is exactly size:
// its credentials plus accepted NODE records of its own signer.
func paddedOwnerHello(t *testing.T, x *terminalFixture, size int) *wirepb.RelayHello {
	t.Helper()
	signer := NewSigner([32]byte{101})
	base := x.a.cfg.Roster.Credentials(x.a.cfg.Keypair.Public)
	seq := uint64(time.Now().UnixMilli())
	record := func(name, meta, endpoints, relays int) []byte {
		seq++
		p := &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_NODE, Seq: seq, Name: strings.Repeat("N", name)}
		if meta > 0 {
			p.Meta = make([]byte, meta)
		}
		for i := range endpoints {
			p.Endpoints = append(p.Endpoints, fmt.Sprintf("wss://h%d.example/", i)+strings.Repeat("p", 128-len("wss://h0.example/")))
		}
		for i := range relays {
			p.Relays = append(p.Relays, fmt.Sprintf("wss://r%d.relay/", i)+strings.Repeat("p", 128-len("wss://r0.relay/")))
		}
		r, err := roster.Sign(signer.private, [32]byte(testNetwork), p)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	full := record(64, 256, 6, 0)
	build := func(pad, name, meta, extra int) (*wirepb.RelayHello, int) {
		records := append([][]byte{}, base...)
		for range pad {
			records = append(records, full)
		}
		records = append(records, record(name, meta, min(extra, 6), max(extra-6, 0)))
		h := &wirepb.RelayHello{Records: records}
		return h, proto.Size(h)
	}
	pad := 0
	for ; pad < 13; pad++ {
		if _, got := build(pad+1, 1, 0, 0); got > size {
			break
		}
	}
	_, floor := build(pad, 1, 0, 0)
	for extra := max((size-floor)/131-1, 0); extra <= 8; extra++ {
		for name := 1; name <= 64; name++ {
			for meta := 0; meta <= 256; meta++ {
				h, got := build(pad, name, meta, extra)
				if got == size {
					return h
				}
				if got > size {
					break
				}
			}
		}
	}
	t.Fatal("cannot size the hello", size)
	return nil
}

// The 16384-byte limit on a hello holds end to end: a hello of exactly that
// size passes the TypeScript terminal, and one byte more is refused by the Go
// caller with the distinct error before any link opens.
func TestTransitTypeScriptProofLimit(t *testing.T) {
	x := startTerminal(t, 0)
	ctx := testCtx(t)
	waitFor(t, "registration", func() bool { return x.b.registerCircuit(ctx, relayConn(x.b, x.endpoint), x.route) })
	p, err := x.open(t, paddedOwnerHello(t, x, 16384))
	if err != nil {
		t.Fatal(err)
	}
	_ = p.Close()
	_, err = x.open(t, paddedOwnerHello(t, x, 16385))
	if !errors.Is(err, ErrRefused) || err.Error() != "keywire: refused: transit proof exceeds 16384 bytes" {
		t.Fatal(err)
	}
}

// direct runs the terminal's two links as the first site would, with a ticket
// the caller fixes, and returns the status the terminal answers the nested
// proof with. The first site itself checks the hello and the ticket before it
// forwards, so only a direct dial reaches the terminal's own checks.
func (x *terminalFixture) direct(t *testing.T, tk *transitTicket, caller Keypair, hello *wirepb.RelayHello) error {
	t.Helper()
	ctx := testCtx(t)
	outer, err := x.route.openLink(ctx, x.first, tk, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = outer.Close() }()
	if _, err = outer.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err = outer.status(); err != nil {
		t.Fatal(err)
	}
	inner, err := linkHandshake(ctx, nestedPath{newFramedStream(outer)}, x.route, caller, transitProof, tk, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inner.Close() }()
	return inner.prove(ctx, hello)
}

// A failure on the terminal's nested link is a status the Go caller maps as
// Go itself does: refused for a hello it will not admit and for a replayed
// ticket, unreachable for a delivery the registered target does not confirm.
func TestTransitTypeScriptFailureStatuses(t *testing.T) {
	x := startTerminal(t, 0)
	ctx := testCtx(t)
	waitFor(t, "registration", func() bool { return x.b.registerCircuit(ctx, relayConn(x.b, x.endpoint), x.route) })
	node, _ := x.a.cfg.Roster.NodeOf(x.f.b.kp.Public)
	caller := x.a.cfg.Keypair
	fresh := func() *transitTicket {
		tk, err := ticket(node, caller.Public, false)
		if err != nil {
			t.Fatal(err)
		}
		return &tk
	}
	t.Run("admission", func(t *testing.T) {
		bad := &wirepb.RelayHello{Records: [][]byte{{1, 2, 3}}}
		if err := x.direct(t, fresh(), caller, bad); !errors.Is(err, ErrRefused) || errors.Is(err, ErrUnreachable) {
			t.Fatal(err)
		}
	})
	t.Run("replay", func(t *testing.T) {
		tk := fresh()
		if err := x.direct(t, tk, caller, x.records()); err != nil {
			t.Fatal(err)
		}
		if err := x.direct(t, tk, caller, x.records()); !errors.Is(err, ErrRefused) {
			t.Fatal(err)
		}
	})
	t.Run("delivery", func(t *testing.T) {
		// The target stays registered but no longer confirms a delivery.
		relayConn(x.b, x.endpoint).registerService(transitDelivery, func(st *mux.Stream) { st.Reset(CodeCancel) })
		if err := x.direct(t, fresh(), caller, x.records()); !errors.Is(err, ErrUnreachable) {
			t.Fatal(err)
		}
	})
}
