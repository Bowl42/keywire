package mux

import (
	"io"
	"testing"
	"time"
)

func TestRestrictToRoster(t *testing.T) {
	a, b := serviceSessions(t)
	ctx := ctx(t)
	existing, err := a.OpenServiceStream(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := b.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	queued, err := a.OpenServiceStream(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	for len(b.accept) == 0 {
		select {
		case <-ctx.Done():
			t.Fatal("application stream was not queued")
		case <-time.After(time.Millisecond):
		}
	}
	b.RestrictToRoster()
	requireReset(t, queued)
	for _, service := range []byte{0, 2, 3} {
		st, err := a.OpenServiceStream(ctx, service)
		if err != nil {
			t.Fatal(err)
		}
		requireReset(t, st)
	}
	incoming := make(chan *Stream, 1)
	b.RegisterService(1, func(st *Stream) { incoming <- st })
	if _, err := a.OpenServiceStream(ctx, 1); err != nil {
		t.Fatal(err)
	}
	select {
	case <-incoming:
	case <-ctx.Done():
		t.Fatal("roster sync was refused")
	}
	requireReset(t, existing)
	if _, err := io.ReadFull(accepted, make([]byte, 1)); err == nil {
		t.Fatal("open application stream survived the restriction")
	}
}
