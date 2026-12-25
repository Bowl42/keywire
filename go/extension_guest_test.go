package keywire

import (
	"errors"
	"io"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
)

// requireRefused fails unless st was reset by the peer with code 1.
func requireRefused(t *testing.T, st interface{ Read([]byte) (int, error) }, what string) {
	t.Helper()
	var reset *ResetError
	if _, err := st.Read(make([]byte, 1)); !errors.As(err, &reset) || !reset.Remote || reset.Code != mux.CodeRefused {
		t.Fatalf("%s: want refusal, got %v", what, err)
	}
}

// guestServingExtensions are a Network's extensions for the guest tests:
// service 20 serves guests, echoing what it reads after the guest's grant,
// and tells events of the connections it is told of; service 21 does not
// serve guests.
func guestServingExtensions(t *testing.T, events chan<- string) []Extension {
	return []Extension{
		{
			Service: 20,
			Guests:  true,
			Serve: func(c *Conn, st *Stream) {
				defer func() { _ = st.Close() }()
				p := st.Peer()
				if p.Role != RoleGuest || p.Guest == nil || p.Grantee() != c.Peer().Grantee() {
					t.Errorf("served peer %+v", p)
					st.Reset(CodeCancel)
					return
				}
				b, _ := io.ReadAll(st)
				_, _ = st.Write(append(append(p.Guest.Grant, ": "...), b...))
			},
			Connected: func(c *Conn, dialer bool) {
				if dialer || c.Peer().Role != RoleGuest {
					t.Errorf("connected dialer %v, peer %+v", dialer, c.Peer())
				}
				events <- "connected"
			},
			Ended: func(*Conn) { events <- "ended" },
		},
		{
			Service: 21,
			Serve: func(_ *Conn, st *Stream) {
				t.Error("an extension not serving guests served one")
				st.Reset(CodeCancel)
			},
			Connected: func(*Conn, bool) { events <- "connected 21" },
		},
	}
}

// An extension that serves guests serves one admitted with a share, in
// both directions, and sees its grant; one that does not refuses it.
func TestExtensionServesGuestWithShare(t *testing.T) {
	events := make(chan string, 8)
	f := newGuestFixtureServing(t, time.Now(), guestServingExtensions(t, events))
	c, server, err := guestConnect(t, f, f.token(t, TokenShare))
	if err != nil {
		t.Fatal(err)
	}
	if e := <-events; e != "connected" {
		t.Fatalf("event %q", e)
	}
	if _, _, ok := server.Admitted(); ok {
		t.Fatal("a guest is admitted")
	}
	if _, _, ok := c.Admitted(); ok {
		t.Fatal("a guest's Node is admitted")
	}
	ctx := testCtx(t)

	// The guest opens the service the Node serves guests.
	st, err := c.OpenExtensionStream(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	_ = st.CloseWrite()
	if got, err := io.ReadAll(st); err != nil || string(got) != "current grant: hi" {
		t.Fatalf("got %q, %v", got, err)
	}
	// The guest may open any extension service; the Node refuses those it
	// does not serve guests, or does not claim.
	for _, service := range []byte{21, 22, LastExtensionService} {
		st, err := c.OpenExtensionStream(ctx, service)
		if err != nil {
			t.Fatal(err)
		}
		requireRefused(t, st, "a service not served to guests")
	}
	if _, err := c.OpenExtensionStream(ctx, FirstExtensionService-1); !errors.Is(err, ErrNotExtension) {
		t.Fatalf("a core service: %v", err)
	}

	// The Node opens the service to the guest, and no other.
	for _, service := range []byte{21, 22} {
		if _, err := server.OpenExtensionStream(ctx, service); !errors.Is(err, ErrNotExtension) {
			t.Fatalf("service %d to a guest: %v", service, err)
		}
	}
	if _, _, err := server.AcceptExtensionStream(ctx); !errors.Is(err, ErrNotExtension) {
		t.Fatalf("accepting on the Node's side: %v", err)
	}
	out, err := server.OpenExtensionStream(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := out.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = out.CloseWrite()
	in, service, err := c.AcceptExtensionStream(ctx)
	if err != nil || service != 20 {
		t.Fatalf("accepted service %d, %v", service, err)
	}
	if in.Peer().Key != f.s.cfg.Keypair.Public {
		t.Fatal("accepted from the wrong peer")
	}
	if got, err := io.ReadAll(in); err != nil || string(got) != "ping" {
		t.Fatalf("got %q, %v", got, err)
	}
	_, _ = in.Write([]byte("pong"))
	_ = in.Close()
	if got, err := io.ReadAll(out); err != nil || string(got) != "pong" {
		t.Fatalf("got %q, %v", got, err)
	}

	_ = c.Close()
	if e := <-events; e != "ended" {
		t.Fatalf("event %q", e)
	}
	if _, _, err := c.AcceptExtensionStream(ctx); err == nil {
		t.Fatal("accepted on a closed connection")
	}
	select {
	case e := <-events:
		t.Fatalf("event %q", e)
	default:
	}
}

// A guest admitted only to redeem an invite gets no extension, even one
// that serves guests.
func TestExtensionRefusesInviteOnlyGuest(t *testing.T) {
	events := make(chan string, 8)
	f := newGuestFixtureServing(t, time.Now(), guestServingExtensions(t, events))
	c, server, err := guestConnect(t, f, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := testCtx(t)
	if _, err := c.OpenExtensionStream(ctx, 20); !errors.Is(err, ErrNotExtension) {
		t.Fatalf("guest opening: %v", err)
	}
	if _, _, err := c.AcceptExtensionStream(ctx); !errors.Is(err, ErrNotExtension) {
		t.Fatalf("guest accepting: %v", err)
	}
	if _, err := server.OpenExtensionStream(ctx, 20); !errors.Is(err, ErrNotExtension) {
		t.Fatalf("Node opening: %v", err)
	}
	for _, service := range []byte{20, 21} {
		raw, err := c.openServiceStream(ctx, service)
		if err != nil {
			t.Fatal(err)
		}
		requireRefused(t, raw, "an invite-only guest's stream")
	}
	// Nor does a guest refuse an extension stream the Node might open
	// regardless, rather than serve it.
	raw, err := server.openServiceStream(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	requireRefused(t, raw, "a stream to an invite-only guest")
	_ = c.Close()
	<-server.Done()
	select {
	case e := <-events:
		t.Fatalf("event %q", e)
	default:
	}
}

// A guest queues at most Limits.ExtensionStreams of the Node's extension
// streams it has not accepted, and refuses those past them.
func TestGuestBoundsExtensionStreams(t *testing.T) {
	events := make(chan string, 8)
	f := newGuestFixtureServing(t, time.Now(), guestServingExtensions(t, events))
	cfg := f.g.cfg
	cfg.Limits.ExtensionStreams = 1
	c, server, err := guestConnect(t, f, f.token(t, TokenShare), cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := testCtx(t)
	first, err := server.OpenExtensionStream(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	second, err := server.OpenExtensionStream(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	requireRefused(t, second, "a stream past the bound")
	in, _, err := c.AcceptExtensionStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = in.Write([]byte("x"))
	_ = in.Close()
	if got, err := io.ReadAll(first); err != nil || string(got) != "x" {
		t.Fatalf("got %q, %v", got, err)
	}
}
