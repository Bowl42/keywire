package mux

import (
	"errors"
	"io"
	"testing"
	"time"
)

func waitDone(t *testing.T, s *Session) error {
	t.Helper()
	select {
	case <-s.Done():
		return s.Err()
	case <-time.After(5 * time.Second):
		t.Fatal("session did not end")
		return nil
	}
}

func TestGoAwayDrains(t *testing.T) {
	gone := make(chan struct{}, 1)
	cfg := testConfig
	cfg.OnGoAway = func() { gone <- struct{}{} }
	a, b := sessionsWith(t, testConfig, cfg)
	st, peer := pair(t, a, b)
	a.GoAway()
	if _, err := a.OpenStream(ctx(t)); !errors.Is(err, ErrGoingAway) {
		t.Fatalf("open after GoAway: %v", err)
	}
	select {
	case <-gone:
	case <-time.After(5 * time.Second):
		t.Fatal("peer not told")
	}
	if _, err := b.OpenStream(ctx(t)); !errors.Is(err, ErrGoingAway) {
		t.Fatalf("peer open after GOAWAY: %v", err)
	}
	// The open stream still carries data both ways.
	if _, err := st.Write([]byte("ab")); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Write([]byte("cd")); err != nil {
		t.Fatal(err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(peer); err != nil || string(got) != "ab" {
		t.Fatalf("peer read %q, %v", got, err)
	}
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(st); err != nil || string(got) != "cd" {
		t.Fatalf("read %q, %v", got, err)
	}
	for _, s := range []*Session{a, b} {
		if err := waitDone(t, s); !errors.Is(err, ErrDrained) {
			t.Fatalf("ended with %v, want ErrDrained", err)
		}
	}
}

func TestGoAwayFollowsOpens(t *testing.T) {
	for range 50 {
		a, b := sessions(t)
		st, err := a.OpenStream(ctx(t))
		if err != nil {
			t.Fatal(err)
		}
		// The OPEN is queued, not written, when GoAway comes.
		a.GoAway()
		if _, err := st.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		peer, err := b.AcceptStream(ctx(t))
		if err != nil {
			t.Fatalf("stream opened before GoAway lost: %v", err)
		}
		if _, err := io.ReadFull(peer, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		_ = st.Close()
		_ = peer.Close()
		if err := waitDone(t, a); !errors.Is(err, ErrDrained) {
			t.Fatalf("ended with %v", err)
		}
	}
}

func TestIdleGoAwayEndsAtOnce(t *testing.T) {
	a, b := sessions(t)
	b.GoAway()
	for _, s := range []*Session{a, b} {
		if err := waitDone(t, s); !errors.Is(err, ErrDrained) {
			t.Fatalf("ended with %v", err)
		}
	}
}
