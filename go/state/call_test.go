package state

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	keywire "github.com/openvandra/keywire/go"
)

func localPeer(b byte) keywire.Peer {
	var p keywire.Peer
	p.Key[0] = b
	return p
}

func TestCallRunsACommandOncePerKey(t *testing.T) {
	az := newAuthz()
	st := openState(t, Options{Authorize: az.authorize})
	var runs atomic.Int32
	if err := st.Handle("count", func(_ context.Context, c Call) error {
		runs.Add(1)
		return c.SetResult(append([]byte("got "), c.Payload...))
	}, Members|Local); err != nil {
		t.Fatal(err)
	}
	peer, id := localPeer(1), [16]byte{7}
	for range 2 {
		out, err := st.Call(t.Context(), peer, KindCommand, id, "count", []byte("a"))
		if err != nil || string(out) != "got a" {
			t.Fatalf("call = %q, %v", out, err)
		}
	}
	if runs.Load() != 1 {
		t.Fatalf("handler ran %d times for one key", runs.Load())
	}
	if _, err := st.Call(t.Context(), peer, KindCommand, id, "count", []byte("b")); failureCode(err) != "conflict" {
		t.Fatalf("another command under the key = %v, want conflict", err)
	}
	if _, err := st.Call(t.Context(), localPeer(2), KindCommand, id, "count", []byte("b")); err != nil || runs.Load() != 2 {
		t.Fatalf("another peer's key ran %d, %v", runs.Load(), err)
	}
	if az.count(KindCommand, "count") != 4 {
		t.Fatalf("Authorize asked %d times, want every call", az.count(KindCommand, "count"))
	}
}

func TestCallRefusedNeverReachesTheHandler(t *testing.T) {
	az := newAuthz()
	st := openState(t, Options{Authorize: az.authorize})
	var runs atomic.Int32
	h := func(context.Context, Call) error { runs.Add(1); return nil }
	src := querySource(func(context.Context, keywire.Peer, []byte) ([]byte, error) { runs.Add(1); return nil, nil })
	for _, err := range []error{
		st.Handle("denied", h, Members|Local),
		st.Handle("remote", h, Members),
		st.HandleQuery("ask", src, Members|Local),
		st.HandleQuery("remote-ask", src, Members),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	az.setDeny("denied", true)
	az.setDeny("ask", true)
	for _, c := range []struct {
		kind Kind
		name string
	}{{KindCommand, "denied"}, {KindCommand, "remote"}, {KindQuery, "ask"}, {KindQuery, "remote-ask"}} {
		if _, err := st.Call(t.Context(), localPeer(1), c.kind, [16]byte{1}, c.name, nil); failureCode(err) != "forbidden" {
			t.Fatalf("%s = %v, want forbidden", c.name, err)
		}
	}
	if runs.Load() != 0 {
		t.Fatalf("a refused call ran its handler %d times", runs.Load())
	}
}

func TestCallAnswersAQueryAndItsRejection(t *testing.T) {
	st := openState(t, Options{})
	if err := st.HandleQuery("echo", querySource(func(_ context.Context, _ keywire.Peer, args []byte) ([]byte, error) {
		if len(args) == 0 {
			return nil, &Rejection{Code: "empty", Message: "say something"}
		}
		return args, nil
	}), Local); err != nil {
		t.Fatal(err)
	}
	if out, err := st.Call(t.Context(), localPeer(1), KindQuery, [16]byte{}, "echo", []byte("hi")); err != nil || string(out) != "hi" {
		t.Fatalf("echo = %q, %v", out, err)
	}
	var rej *Rejection
	if _, err := st.Call(t.Context(), localPeer(1), KindQuery, [16]byte{}, "echo", nil); !errors.As(err, &rej) || rej.Code != "empty" {
		t.Fatalf("empty echo = %v, want its rejection", err)
	}
	if _, err := st.Call(t.Context(), localPeer(1), KindQuery, [16]byte{}, "missing", nil); failureCode(err) != "not_found" {
		t.Fatalf("missing = %v, want not_found", err)
	}
}

func TestLocalIsOnlyForCommandsAndQueries(t *testing.T) {
	st := openState(t, Options{})
	if err := st.HandleChannel("ch", func(context.Context, keywire.Peer, []byte, Channel) error { return nil }, Members|Local); err == nil {
		t.Fatal("a channel took Local")
	}
	if _, err := Open(t.Context(), Options{Store: memStore(t), Collections: []Collection{{Name: "c", Mode: Owned, Access: Local}}}); err == nil {
		t.Fatal("a collection took Local")
	}
}

type querySource func(context.Context, keywire.Peer, []byte) ([]byte, error)

func (f querySource) Query(ctx context.Context, p keywire.Peer, args []byte) ([]byte, error) {
	return f(ctx, p, args)
}
