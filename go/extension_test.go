package keywire

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"

	"github.com/openvandra/keywire/go/internal/mux"
)

func TestNewTakesOnlyExtensionsOfTheirOwnServices(t *testing.T) {
	kp, _ := GenerateKeypair()
	serve := func(*Conn, *Stream) {}
	for name, exts := range map[string][]Extension{
		"a core service":    {{Service: 1, Serve: serve}},
		"service 7":         {{Service: 7, Serve: serve}},
		"service 15":        {{Service: 15, Serve: serve}},
		"one claimed twice": {{Service: 16, Serve: serve}, {Service: 16, Serve: serve}},
		"no Serve":          {{Service: 17}},
		"Attach refusing":   {{Service: 17, Serve: serve, Attach: func(Attachment) error { return errors.New("no") }}},
	} {
		if _, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: networkRoster(t, testNetwork), Extensions: exts}); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	var attached Key
	exts := []Extension{{Service: 16, Serve: serve}, {Service: 255, Serve: serve, Attach: func(a Attachment) error { attached = a.Self; return nil }}}
	n, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: networkRoster(t, testNetwork), Extensions: exts})
	if err != nil {
		t.Fatal(err)
	}
	_ = n.Close()
	if attached != kp.Public {
		t.Fatal("Attach was not given the Network's key")
	}
}

// An extension's streams pass between admitted devices; it hears of each
// connection established and ended; and a service no extension claims
// cannot be opened.
func TestExtensionServesItsService(t *testing.T) {
	aKey, _ := GenerateKeypair()
	bKey, _ := GenerateKeypair()
	roster := networkRoster(t, testNetwork, aKey.Public, bKey.Public)
	type event struct {
		conn   *Conn
		dialer bool
		ended  bool
	}
	events := make(chan event, 8)
	ext := func() Extension {
		return Extension{
			Service: 20,
			Serve: func(c *Conn, st *Stream) {
				defer func() { _ = st.Close() }()
				b, _ := io.ReadAll(st)
				_, _ = st.Write(append([]byte("echo "), b...))
			},
			Connected: func(c *Conn, dialer bool) { events <- event{conn: c, dialer: dialer} },
			Ended:     func(c *Conn) { events <- event{conn: c, ended: true} },
		}
	}
	_, aURL := peerTestNetwork(t, Config{App: testApp, Network: testNetwork, Keypair: aKey, Roster: roster, Extensions: []Extension{ext()}})
	b, _ := peerTestNetwork(t, Config{App: testApp, Network: testNetwork, Keypair: bKey, Roster: roster, Extensions: []Extension{ext()}})
	c, err := b.dial(testCtx(t), aURL, aKey.Public)
	if err != nil {
		t.Fatal(err)
	}
	dialers := map[bool]bool{}
	for range 2 {
		e := <-events
		if e.ended {
			t.Fatal("ended before it was established")
		}
		dialers[e.dialer] = true
	}
	if !dialers[true] || !dialers[false] {
		t.Fatalf("dialer flags %v", dialers)
	}
	if local, remote, ok := c.Admitted(); !ok || local != RoleMember || remote != RoleMember {
		t.Fatalf("admitted %v %v %v", local, remote, ok)
	}
	if _, err := c.OpenExtensionStream(testCtx(t), 21); !errors.Is(err, ErrNotExtension) {
		t.Fatalf("an unclaimed service: %v", err)
	}
	// A stream naming an extension service the peer does not claim is
	// refused, code 1.
	for _, service := range []byte{16, 21, 255} {
		raw, err := c.openServiceStream(testCtx(t), service)
		if err != nil {
			t.Fatal(err)
		}
		var reset *ResetError
		if _, err := raw.Read(make([]byte, 1)); !errors.As(err, &reset) || !reset.Remote || reset.Code != mux.CodeRefused {
			t.Fatalf("service %d: want refusal, got %v", service, err)
		}
	}
	if _, err := c.OpenExtensionStream(testCtx(t), 0); !errors.Is(err, ErrNotExtension) {
		t.Fatalf("a core service: %v", err)
	}
	st, err := c.OpenExtensionStream(testCtx(t), 20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	_ = st.CloseWrite()
	got, err := io.ReadAll(st)
	if err != nil || string(got) != "echo hi" {
		t.Fatalf("got %q, %v", got, err)
	}
	_ = c.Close()
	for range 2 {
		if e := <-events; !e.ended {
			t.Fatal("not told of the end")
		}
	}
}

// Serve runs apart from the connection's read loop, so a Serve reading its
// stream gets what the peer sends next; and past Limits.ExtensionStreams a
// stream is refused, code 1, while the others are served.
func TestExtensionServesApartFromTheReadLoop(t *testing.T) {
	aKey, _ := GenerateKeypair()
	bKey, _ := GenerateKeypair()
	roster := networkRoster(t, testNetwork, aKey.Public, bKey.Public)
	started := make(chan struct{}, 2)
	ext := Extension{
		Service: 20,
		Serve: func(c *Conn, st *Stream) {
			defer func() { _ = st.Close() }()
			started <- struct{}{}
			b, _ := io.ReadAll(st)
			_, _ = st.Write(append([]byte("echo "), b...))
		},
	}
	limits := Limits{ExtensionStreams: 1}
	_, aURL := peerTestNetwork(t, Config{App: testApp, Network: testNetwork, Keypair: aKey, Roster: roster, Limits: limits, Extensions: []Extension{ext}})
	b, _ := peerTestNetwork(t, Config{App: testApp, Network: testNetwork, Keypair: bKey, Roster: roster, Limits: limits, Extensions: []Extension{ext}})
	ctx := testCtx(t)
	c, err := b.dial(ctx, aURL, aKey.Public)
	if err != nil {
		t.Fatal(err)
	}
	open := func() (*Stream, error) {
		st, err := c.OpenExtensionStream(ctx, 20)
		if err != nil {
			t.Fatal(err)
		}
		context.AfterFunc(ctx, func() { st.Reset(CodeCancel) })
		_, err = st.Write([]byte("a"))
		return st, err
	}
	first, err := open()
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("first stream not served")
	}
	// The refusal may reach the stream before its write or after it.
	second, err := open()
	if err == nil {
		_, err = second.Read(make([]byte, 1))
	}
	var reset *ResetError
	if !errors.As(err, &reset) || !reset.Remote || reset.Code != mux.CodeRefused {
		t.Fatalf("stream past the bound: want refusal, got %v", err)
	}
	if _, err := first.Write([]byte("b")); err != nil {
		t.Fatal(err)
	}
	_ = first.CloseWrite()
	got, err := io.ReadAll(first)
	if err != nil || string(got) != "echo ab" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// Network.OpenExtensionStream opens on the best connection to a device,
// connecting first if there is none, and chooses again for each stream:
// after its connection ends, the next stream dials the device itself, and
// a connection going away between choosing it and opening on it gives way
// to another.
func TestNetworkOpensExtensionStreamsToAPeer(t *testing.T) {
	echo := Extension{Service: 20, Serve: func(_ *Conn, st *Stream) {
		defer func() { _ = st.Close() }()
		b, _ := io.ReadAll(st)
		_, _ = st.Write(append([]byte("echo "), b...))
	}}
	d := nodeDevices(t, 2, echo)
	serveNodeTest(t, d[1])
	grantTest(t, d[0].net.cfg.Roster, nodeTestSigner(1), Grant{Kind: GrantNode, Name: "Node", Endpoints: []string{d[1].url}})
	a, b := d[0].net, d[1].kp.Public
	ask := func() *Conn {
		t.Helper()
		st, err := a.OpenExtensionStream(testCtx(t), b, 20)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Write([]byte("hi")); err != nil {
			t.Fatal(err)
		}
		_ = st.CloseWrite()
		got, err := io.ReadAll(st)
		if err != nil || string(got) != "echo hi" {
			t.Fatalf("answer %q %v", got, err)
		}
		return st.conn
	}
	first := ask()
	_ = first.Close()
	<-first.Done()
	second := ask()
	if second == first {
		t.Fatal("opened on the closed connection")
	}
	// The connection chosen goes away before the stream is opened on it.
	var once sync.Once
	testOpenChosen = func(c *Conn) {
		once.Do(func() {
			if c != second {
				t.Errorf("chose %p, want %p", c, second)
			}
			c.sess.GoAway()
		})
	}
	t.Cleanup(func() { testOpenChosen = nil })
	if third := ask(); third == second {
		t.Fatal("opened on the connection going away")
	}
	testOpenChosen = nil
	for _, s := range []byte{0, 15, 21} {
		if _, err := a.OpenExtensionStream(testCtx(t), b, s); !errors.Is(err, ErrNotExtension) {
			t.Fatalf("service %d: %v", s, err)
		}
	}
	if _, err := a.OpenExtensionStream(testCtx(t), d[0].kp.Public, 20); !errors.Is(err, ErrSelf) {
		t.Fatalf("self: %v", err)
	}
}
