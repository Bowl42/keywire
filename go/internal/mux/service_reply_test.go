package mux

import (
	"io"
	"testing"
)

func TestServiceReplyAndClose(t *testing.T) {
	a, b := serviceSessions(t)
	b.RegisterService(2, func(st *Stream) { st.ReplyAndClose(4) })
	st, err := a.OpenServiceStream(ctx(t), 2)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(st)
	if err != nil || len(got) != 1 || got[0] != 4 {
		t.Fatalf("reply %v: %v", got, err)
	}
}

func TestServiceReplyWithoutCreditDoesNotBlockReadLoop(t *testing.T) {
	a, b := serviceSessions(t)
	b.mu.Lock()
	b.connSend = 0
	b.mu.Unlock()
	b.RegisterService(2, func(st *Stream) { st.ReplyAndClose(4) })
	st, err := a.OpenServiceStream(ctx(t), 2)
	if err != nil {
		t.Fatal(err)
	}
	requireReset(t, st)
	app, err := a.OpenServiceStream(ctx(t), 0)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := b.AcceptStream(ctx(t))
	if err != nil || app.ID() != peer.ID() {
		t.Fatalf("read loop stopped dispatching: %v", err)
	}
}
