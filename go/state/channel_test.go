package state

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	keywire "github.com/Bowl42/keywire/go"
)

// newNodePair starts two owner Nodes, the first serving node, connected,
// with a Client of it from the second.
func newNodePair(t *testing.T, node *State) *pair {
	t.Helper()
	w := newWorld(t)
	ak, bk := w.owner("A"), w.owner("B")
	p := &pair{w: w, node: w.start(ak, node), member: w.start(bk, openState(t, Options{}))}
	connect(t, p.member, p.node)
	p.cl = client(t, p.member, p.node)
	return p
}

func echoChannel(ctx context.Context, _ keywire.Peer, payload []byte, ch Channel) error {
	if err := ch.Send(ctx, payload); err != nil {
		return err
	}
	for {
		data, err := ch.Recv(ctx)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := ch.Send(ctx, data); err != nil {
			return err
		}
	}
}

func TestChannelRoundTrip(t *testing.T) {
	node := openState(t, Options{Collections: []Collection{owned}})
	must(node.HandleChannel("echo", echoChannel, Nodes))
	p := newNodePair(t, node)
	ctx := testCtx(t)
	ch, err := p.cl.OpenChannel(ctx, "echo", []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ch.Recv(ctx); err != nil || string(got) != "hello" {
		t.Fatalf("greeting: %q %v", got, err)
	}
	if err := ch.Send(ctx, make([]byte, DefaultLimits().MaxChannelMessage+1)); err == nil {
		t.Fatal("an oversized message taken")
	}
	for _, msg := range []string{"one", "", "three"} {
		if err := ch.Send(ctx, []byte(msg)); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"one", "", "three"} {
		if got, err := ch.Recv(ctx); err != nil || string(got) != want {
			t.Fatalf("echo: %q %v, want %q", got, err, want)
		}
	}
	for range 2 {
		if err := ch.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ch.Recv(ctx); !errors.Is(err, io.EOF) {
		t.Fatalf("end: %v", err)
	}
	if err := ch.Send(ctx, []byte("late")); err == nil {
		t.Fatal("a send after close taken")
	}
}

func TestChannelPeerGoingAway(t *testing.T) {
	node := openState(t, Options{Collections: []Collection{owned}})
	left := make(chan struct{})
	must(node.HandleChannel("wait", func(ctx context.Context, _ keywire.Peer, _ []byte, _ Channel) error {
		<-ctx.Done()
		close(left)
		return ctx.Err()
	}, Nodes))
	must(node.HandleChannel("refuse", func(ctx context.Context, _ keywire.Peer, _ []byte, ch Channel) error {
		if _, err := ch.Recv(ctx); err != nil {
			return err
		}
		return &Rejection{Code: "invalid", Message: "refused"}
	}, Nodes))
	p := newNodePair(t, node)
	ctx := testCtx(t)
	open, cancel := context.WithCancel(ctx)
	if _, err := p.cl.OpenChannel(open, "wait", nil); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-left:
	case <-ctx.Done():
		t.Fatal("the handler did not learn the peer left")
	}
	ch, err := p.cl.OpenChannel(ctx, "refuse", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ch.Close() }()
	if err := ch.Send(ctx, []byte("no")); err != nil {
		t.Fatal(err)
	}
	var f *Failure
	if _, err := ch.Recv(ctx); !errors.As(err, &f) || f.Code != "invalid" {
		t.Fatalf("rejection: %v", err)
	}
	if err := ch.Send(ctx, []byte("late")); !errors.As(err, &f) || f.Code != "invalid" {
		t.Fatalf("a send after the refusal: %v", err)
	}
}

func TestChannelAuth(t *testing.T) {
	node := openState(t, Options{Collections: []Collection{owned}})
	must(node.HandleChannel("private", func(context.Context, keywire.Peer, []byte, Channel) error { return nil }, Members))
	p := newNodePair(t, node)
	if _, err := p.cl.OpenChannel(testCtx(t), "private", nil); failureCode(err) != "forbidden" {
		t.Fatalf("a members' channel to a Node: %v", err)
	}
	if _, err := p.cl.OpenChannel(testCtx(t), "unknown", nil); failureCode(err) != "not_found" {
		t.Fatalf("an unknown channel: %v", err)
	}
}

func TestChannelCap(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	node := openState(t, Options{Collections: []Collection{owned}, Limits: Limits{ChannelsPerConn: 3}})
	must(node.HandleChannel("wait", func(ctx context.Context, _ keywire.Peer, _ []byte, _ Channel) error {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil
	}, Members))
	p := newPair(t, node)
	ctx := testCtx(t)
	var first Channel
	for i := range 3 {
		ch, err := p.cl.OpenChannel(ctx, "wait", nil)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		defer func() { _ = ch.Close() }()
		if i == 0 {
			first = ch
		}
	}
	if _, err := p.cl.OpenChannel(ctx, "wait", nil); failureCode(err) != "busy" {
		t.Fatalf("one too many: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	for {
		ch, err := p.cl.OpenChannel(ctx, "wait", nil)
		if err == nil {
			_ = ch.Close()
			break
		}
		if failureCode(err) != "busy" || ctx.Err() != nil {
			t.Fatalf("the released channel's place: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestChannelRoute(t *testing.T) {
	node := openState(t, Options{})
	must(node.HandleChannel("echo", echoChannel, Nodes))
	p := newNodePair(t, node)
	ch, err := p.cl.OpenChannel(testCtx(t), "echo", nil)
	if err != nil {
		t.Fatal(err)
	}
	want, ok := ChannelRoute(ch)
	if !ok || want.Kind != "direct" || want.ConnID == 0 || want.Via != "" || want.Second != "" || want.MuxID != ch.(*channel).x.st.MuxID() {
		t.Fatal(want, ok)
	}
	for _, other := range []Channel{nil, (*channel)(nil), &channel{}, &channel{x: &conv{}}, &channel{x: &conv{st: &keywire.Stream{}}}, struct{ Channel }{ch}} {
		if r, ok := ChannelRoute(other); ok || r != (keywire.StreamRoute{}) {
			t.Fatal(r, ok)
		}
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = ch.Close() }()
	for range 100 {
		if got, ok := ChannelRoute(ch); !ok || got != want {
			t.Fatal(got, ok)
		}
	}
	<-done
	if got, ok := ChannelRoute(ch); !ok || got != want {
		t.Fatal(got, ok)
	}
}

func TestChannelRouteServerSide(t *testing.T) {
	node := openState(t, Options{})
	seen := make(chan keywire.StreamRoute, 1)
	must(node.HandleChannel("route", func(ctx context.Context, _ keywire.Peer, _ []byte, ch Channel) error {
		r, ok := ChannelRoute(ch)
		if !ok {
			r = keywire.StreamRoute{}
		}
		seen <- r
		return ch.Send(ctx, []byte{1})
	}, Nodes))
	p := newNodePair(t, node)
	ctx := testCtx(t)
	ch, err := p.cl.OpenChannel(ctx, "route", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ch.Recv(ctx); err != nil {
		t.Fatal(err)
	}
	r := <-seen
	if r.ConnID == 0 || r.Kind != "direct" || r.Via != "" || r.Second != "" {
		t.Fatal(r)
	}
}
