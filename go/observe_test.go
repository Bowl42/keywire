package keywire

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/internal/wspath"
	"github.com/openvandra/keywire/go/observe"
	"github.com/openvandra/keywire/go/observe/observetest"
)

func awaitObservation(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatal("observation did not arrive")
		}
		time.Sleep(time.Millisecond)
	}
}
func observedNetworks(t *testing.T, mod func(*Config)) (*Network, *Network, string, *observetest.Recorder) {
	t.Helper()
	r := new(observetest.Recorder)
	a, _ := GenerateKeypair()
	b, _ := GenerateKeypair()
	roster := networkRoster(t, testNetwork, a.Public)
	signer := NewSigner([32]byte{83})
	grantTest(t, roster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: b.Public, Name: "Node"})
	other := networkRoster(t, testNetwork)
	if _, err := other.Apply(roster.Records()); err != nil {
		t.Fatal(err)
	}
	server, err := New(Config{App: testApp, Network: testNetwork, Keypair: b, Roster: other, Passive: true, Observer: r})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(server)
	endpoint := "ws" + strings.TrimPrefix(srv.URL, "http") + "/private"
	grantTest(t, roster, signer, Grant{Kind: GrantNode, Name: "Node", Endpoints: []string{endpoint}})
	cfg := Config{App: testApp, Network: testNetwork, Keypair: a, Roster: roster, Passive: true, Observer: r}
	if mod != nil {
		mod(&cfg)
	}
	client, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(); _ = server.Close(); srv.Close() })
	return client, server, endpoint, r
}
func closeObservedNetworks(t *testing.T, a, b *Network, r *observetest.Recorder) {
	t.Helper()
	_ = a.Close()
	_ = b.Close()
	awaitObservation(t, func() bool {
		return len(r.Events("keywire.conn.up")) == len(r.Events("keywire.conn.down")) && len(r.Problems(false)) == 0
	})
	for _, e := range r.Events("") {
		for _, a := range e.Attrs {
			if strings.Contains(a.Value.AsString(), "private") || strings.Contains(a.Value.AsString(), "secret") {
				t.Fatal("private event attribute", a)
			}
		}
	}
	for _, s := range r.Spans("") {
		if s.Ended != 1 {
			t.Fatal("unbalanced span", s.Op.Name)
		}
		for _, a := range append(s.Op.Attrs, s.End.Attrs...) {
			if strings.Contains(a.Value.AsString(), "private") || strings.Contains(a.Value.AsString(), "secret") {
				t.Fatal("private span attribute", a)
			}
		}
	}
}
func TestObserveExplicitAndStreams(t *testing.T) {
	a, b, endpoint, r := observedNetworks(t, nil)
	if err := a.Connect(testCtx(t), endpoint, b.cfg.Keypair.Public); err != nil {
		t.Fatal(err)
	}
	st, err := a.OpenStream(testCtx(t), b.cfg.Keypair.Public)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := b.AcceptStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if st.ConnID() == 0 || st.streamAttr() != strconv.FormatUint(st.ConnID(), 10)+"/"+strconv.FormatUint(st.MuxID(), 10) {
		t.Fatal(st.streamAttr())
	}
	if st.ConnID() == remote.ConnID() {
		t.Fatal("connection ids collided across Networks")
	}
	st.Reset(1)
	remote.Reset(0)
	closeObservedNetworks(t, a, b, r)
	for _, name := range []string{"keywire.connect", "keywire.dial", "keywire.accept", "keywire.stream.open"} {
		spans := r.Spans(name)
		if len(spans) == 0 {
			t.Fatal("missing", name)
		}
		for _, s := range spans {
			if s.End.Class != observe.ClassOK {
				t.Fatalf("%s: %+v", name, s.End)
			}
		}
	}
	if len(r.Events("keywire.path.change")) < 2 {
		t.Fatal("missing primary changes")
	}
	if len(r.Events("keywire.stream.begin")) != len(r.Events("keywire.stream.end")) {
		t.Fatal("unbalanced streams")
	}
}
func TestObserveSharedAcquisitionCancellation(t *testing.T) {
	gate := make(chan struct{})
	entered := make(chan struct{})
	var client *Network
	a, b, _, r := observedNetworks(t, func(cfg *Config) {
		cfg.peerOptions = &peerOptions{dial: func(ctx context.Context, url string, key Key) (*Conn, error) {
			close(entered)
			select {
			case <-gate:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return client.dial(ctx, url, key)
		}}
	})
	client = a
	first, cancel := context.WithCancel(context.Background())
	err1 := make(chan error, 1)
	err2 := make(chan error, 1)
	go func() {
		st, err := a.OpenStream(first, b.cfg.Keypair.Public)
		if st != nil {
			st.Reset(0)
		}
		err1 <- err
	}()
	<-entered
	go func() {
		st, err := a.OpenStream(testCtx(t), b.cfg.Keypair.Public)
		if st != nil {
			st.Reset(0)
		}
		err2 <- err
	}()
	awaitObservation(t, func() bool { return len(r.Spans("keywire.connect.wait")) == 2 })
	cancel()
	if err := <-err1; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	close(gate)
	if err := <-err2; err != nil {
		t.Fatal(err)
	}
	closeObservedNetworks(t, a, b, r)
	acquisitions := r.Spans("keywire.connect")
	if len(acquisitions) != 1 {
		t.Fatal(len(acquisitions))
	}
	id, _ := acquisitions[0].Attr("acquisition")
	canceled := 0
	shared := 0
	for _, s := range r.Spans("keywire.connect.wait") {
		got, _ := s.Attr("acquisition")
		if got.AsInt() != id.AsInt() || len(s.Op.Links) != 1 {
			t.Fatal("missing correlation")
		}
		v, _ := s.Attr("shared")
		if v.AsBool() {
			shared++
		}
		if s.End.Class == observe.ClassCanceled {
			canceled++
		}
	}
	if shared != 1 || canceled != 1 {
		t.Fatal(shared, canceled)
	}
}
func TestObserveFailuresAndRace(t *testing.T) {
	a, b, _, r := observedNetworks(t, nil)
	if _, err := a.OpenStream(testCtx(t), a.cfg.Keypair.Public); err != ErrSelf {
		t.Fatal(err)
	}
	if _, err := a.OpenExtensionStream(testCtx(t), b.cfg.Keypair.Public, 1); err != ErrNotExtension {
		t.Fatal(err)
	}
	if _, err := a.OpenStream(testCtx(t), Key{78}); !errors.Is(err, ErrUnreachable) {
		t.Fatal(err)
	}
	started := make(chan struct{})
	finished := make(chan struct{})
	_, err := racePaths(context.Background(), []candidate{{dial: func(ctx context.Context) (*Conn, error) {
		close(started)
		<-ctx.Done()
		defer close(finished)
		return a.dial(ctx, "ws://127.0.0.1:1/private", b.cfg.Keypair.Public)
	}}, {dial: func(context.Context) (*Conn, error) { <-started; return nil, nil }}}, true)
	if err != nil {
		t.Fatal(err)
	}
	<-finished
	closeObservedNetworks(t, a, b, r)
	spans := r.Spans("keywire.dial")
	last := spans[len(spans)-1]
	cause, _ := last.Attr("cause")
	if last.End.Class != observe.ClassCanceled || cause.AsString() != "race" {
		t.Fatal(last.End)
	}
}
func TestObserveOutcomeClasses(t *testing.T) {
	for _, tt := range []struct {
		err   error
		class observe.Class
	}{{nil, observe.ClassOK}, {context.Canceled, observe.ClassCanceled}, {context.DeadlineExceeded, observe.ClassTimeout}, {ErrBusy, observe.ClassBusy}, {mux.ErrTooManyStreams, observe.ClassBusy}, {ErrRefused, observe.ClassRefused}, {ErrNotAdmitted, observe.ClassRefused}, {ErrUnreachable, observe.ClassUnreachable}, {ErrClosed, observe.ClassClosed}, {mux.ErrProtocol, observe.ClassProtocol}, {ErrIncompatibleVersion, observe.ClassProtocol}} {
		r := new(observetest.Recorder)
		ctx, end := r.Start(context.Background(), observe.Op{Name: "keywire.dial"})
		end(observationEnd(ctx, tt.err))
		if got := r.Spans("")[0].End.Class; got != tt.class {
			t.Fatalf("%v: %s", tt.err, got)
		}
		if p := r.Problems(false); len(p) != 0 {
			t.Fatal(p)
		}
	}
}
func TestNilOpenObservationAllocations(t *testing.T) {
	n := &Network{cfg: Config{Keypair: Keypair{Public: Key{1}}}}
	baseline := testing.AllocsPerRun(100, func() { _, _ = n.openTo(context.Background(), Key{1}, nil) })
	without := testing.AllocsPerRun(100, func() { _, _ = n.OpenStream(context.Background(), Key{1}) })
	if without != baseline {
		t.Fatalf("nil observation added allocations: %g vs %g", without, baseline)
	}
	n.cfg.Observer = new(observetest.Recorder)
	with := testing.AllocsPerRun(100, func() { _, _ = n.OpenStream(context.Background(), Key{1}) })
	if with <= without {
		t.Fatal("observer path not exercised")
	}
}

func TestObserveRTC(t *testing.T) {
	a, b, endpoint, r := observedNetworks(t, nil)
	if err := a.Connect(testCtx(t), endpoint, b.cfg.Keypair.Public); err != nil {
		t.Fatal(err)
	}
	c, err := a.dialRTC(testCtx(t), a.primary(b.cfg.Keypair.Public))
	if err != nil {
		t.Fatal(err)
	}
	if c.transport != "webrtc" {
		t.Fatal(c.transport)
	}
	closeObservedNetworks(t, a, b, r)
	spans := r.Spans("keywire.rtc")
	if len(spans) != 2 {
		t.Fatal(len(spans))
	}
	for _, s := range spans {
		if s.End.Class != observe.ClassOK {
			t.Fatal(s.End)
		}
		side, _ := s.Attr("side")
		if side.AsString() == "answer" && !s.Op.Root {
			t.Fatal("answer not root")
		}
		if side.AsString() == "offer" && (s.Parent == nil || s.Parent.Op.Name != "keywire.dial") {
			t.Fatal("offer has wrong parent")
		}
		if _, ok := s.Attr("candidate_local"); !ok {
			t.Fatal("missing selected pair")
		}
	}
}
func TestObserveForward(t *testing.T) {
	a, node, endpoint, r := observedNetworks(t, nil)
	kp, _ := GenerateKeypair()
	admitKey(t, node.cfg.Roster, kp.Public)
	admitKey(t, a.cfg.Roster, kp.Public)
	target, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: node.cfg.Roster, Passive: true, Observer: r})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = target.Close() }()
	if err := target.Connect(testCtx(t), endpoint, node.cfg.Keypair.Public); err != nil {
		t.Fatal(err)
	}
	// Connect may return before the Node has the connection to forward on.
	waitFor(t, "the target is not connected", func() bool { return node.primary(kp.Public) != nil })
	if err := a.Connect(testCtx(t), endpoint, node.cfg.Keypair.Public); err != nil {
		t.Fatal(err)
	}
	c, err := a.dialVia(testCtx(t), a.primary(node.cfg.Keypair.Public), kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	if c.routeObserved() != "forwarded" {
		t.Fatal(c.routeObserved())
	}
	_ = c.Close()
	_ = target.Close()
	closeObservedNetworks(t, a, node, r)
	if len(r.Spans("keywire.forward")) != 1 {
		t.Fatal("missing forward")
	}
	statuses := r.Events("keywire.forward.status")
	if len(statuses) == 0 {
		t.Fatal("missing status")
	}
}
func TestObservedEndpointPrivacy(t *testing.T) {
	for raw, want := range map[string]string{"wss://user:password@example.com/private?token=secret": "wss://example.com:443", "ws://[::1]:123/private": "ws://[::1]:123", "invalid": ""} {
		if got := observedEndpoint(raw); got != want {
			t.Fatalf("endpoint %q != %q", got, want)
		}
	}
}

func TestObserveRelayRegistration(t *testing.T) {
	a, b, _, r := observedNetworks(t, nil)
	relay := relayTestServer(t, RelayConfig{})
	srv := httptest.NewServer(relay)
	defer srv.Close()
	c, err := a.dialRelay(testCtx(t), "ws"+strings.TrimPrefix(srv.URL, "http")+"/")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	closeObservedNetworks(t, a, b, r)
	spans := r.Spans("keywire.relay.register")
	if len(spans) != 1 || spans[0].End.Class != observe.ClassOK {
		t.Fatal(spans)
	}
}
func TestObserveFirstTerminalCause(t *testing.T) {
	c := new(Conn)
	c.terminalObserved("revoked")
	done := make(chan struct{}, 16)
	for range 16 {
		go func() { c.terminalObserved("closed"); done <- struct{}{} }()
	}
	for range 16 {
		<-done
	}
	if got := *c.terminal.Load(); got != "revoked" {
		t.Fatal(got)
	}
}
func TestNilConnectObservationAllocations(t *testing.T) {
	n := &Network{cfg: Config{Keypair: Keypair{Public: Key{1}}}}
	if got := testing.AllocsPerRun(100, func() { _ = n.Connect(context.Background(), "", Key{1}) }); got != 0 {
		t.Fatal(got)
	}
	n.cfg.Observer = new(observetest.Recorder)
	if got := testing.AllocsPerRun(100, func() { _ = n.Connect(context.Background(), "", Key{1}) }); got == 0 {
		t.Fatal("observer not exercised")
	}
}

func TestObserveDialFailureClasses(t *testing.T) {
	for _, kind := range []string{"transport", "canceled", "timeout", "protocol", "error", "busy"} {
		t.Run(kind, func(t *testing.T) {
			a, b, endpoint, r := observedNetworks(t, func(cfg *Config) { cfg.Limits.HandshakeTimeout = 30 * time.Millisecond })
			ctx := testCtx(t)
			url := "ws://127.0.0.1:1/"
			want := observe.ClassTransport
			switch kind {
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				want = observe.ClassCanceled
			case "error":
				url = "not a URL"
				want = observe.ClassError
			case "timeout":
				want = observe.ClassTimeout
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					ws, err := wspath.Accept(w, req, maxWireMessage)
					if err != nil {
						return
					}
					defer func() { _ = ws.Close() }()
					_, _ = ws.ReadInto(req.Context(), nil)
					_, _ = ws.ReadInto(req.Context(), nil)
				}))
				defer srv.Close()
				url = "ws" + strings.TrimPrefix(srv.URL, "http") + "/"
			case "protocol":
				want = observe.ClassProtocol
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					ws, err := websocket.Accept(w, req, &websocket.AcceptOptions{Subprotocols: []string{wspath.Subprotocol}})
					if err == nil {
						_ = ws.Close(websocket.StatusCode(StatusIncompatible), "incompatible version")
					}
				}))
				defer srv.Close()
				url = "ws" + strings.TrimPrefix(srv.URL, "http") + "/"
			case "busy":
				want = observe.ClassBusy
				if err := a.Connect(ctx, endpoint, b.cfg.Keypair.Public); err != nil {
					t.Fatal(err)
				}
				b.forward.active.Store(forwardsPerNode)
			}
			var err error
			if kind == "busy" {
				_, err = a.dialVia(ctx, a.primary(b.cfg.Keypair.Public), Key{77})
				b.forward.active.Store(0)
			} else {
				_, err = a.dial(ctx, url, b.cfg.Keypair.Public)
			}
			if err == nil {
				t.Fatal("expected failure")
			}
			closeObservedNetworks(t, a, b, r)
			spans := r.Spans("keywire.dial")
			got := spans[len(spans)-1].End.Class
			if got != want {
				t.Fatalf("got %s want %s: %v", got, want, err)
			}
		})
	}
}
func TestObserveAdmissionRefusedAndProtocol(t *testing.T) {
	for _, kind := range []string{"refused", "protocol"} {
		t.Run(kind, func(t *testing.T) {
			a, b, endpoint, r := observedNetworks(t, nil)
			if kind == "refused" {
				kp, _ := GenerateKeypair()
				unknown, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: networkRoster(t, testNetwork), Passive: true, Observer: r})
				if err != nil {
					t.Fatal(err)
				}
				if err := unknown.Connect(testCtx(t), endpoint, b.cfg.Keypair.Public); err == nil {
					t.Fatal("admitted unknown device")
				}
				_ = unknown.Close()
			} else {
				ws, err := wspath.Dial(testCtx(t), endpoint, maxWireMessage)
				if err != nil {
					t.Fatal(err)
				}
				_ = ws.Write(testCtx(t), []byte{0xff, 1})
				_, _ = ws.ReadInto(testCtx(t), nil)
				_ = ws.Close()
			}
			closeObservedNetworks(t, a, b, r)
			spans := r.Spans("keywire.accept")
			if len(spans) != 1 {
				t.Fatal(len(spans))
			}
			want := observe.ClassRefused
			if kind == "protocol" {
				want = observe.ClassProtocol
			}
			if spans[0].End.Class != want {
				t.Fatal(spans[0].End)
			}
		})
	}
}
