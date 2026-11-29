package mux

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"
	"time"
)

// pair opens a stream from a and accepts it at b.
func pair(t *testing.T, a, b *Session) (*Stream, *Stream) {
	t.Helper()
	st, err := a.OpenStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	peer, err := b.AcceptStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(peer, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	return st, peer
}

func TestCloseDeliversWhatWasWritten(t *testing.T) {
	a, b := sessions(t)
	st, peer := pair(t, a, b)
	want := bytes.Repeat([]byte("x"), 3*StreamWindow)
	go func() {
		_, _ = st.Write(want)
		_ = st.Close()
	}()
	// The peer has not closed, and reads only after Close was called.
	got, err := io.ReadAll(peer)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("read %d bytes, %v; want %d", len(got), err, len(want))
	}
	if _, err := st.Read(make([]byte, 1)); !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("read after Close: %v", err)
	}
}

func TestCloseDropsWhatComesUntilThePeerCloses(t *testing.T) {
	a, b := sessions(t)
	st, peer := pair(t, a, b)
	if _, err := peer.Write(make([]byte, StreamWindow/2)); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	// Dropped data returns its credit: the peer writes far past one window.
	done := make(chan error, 1)
	go func() {
		_, err := peer.Write(make([]byte, 4*StreamWindow))
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the peer's writes waited on a closed stream")
	}
	if _, err := io.ReadAll(peer); err != nil {
		t.Fatal(err)
	}
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for a.StreamCount() != 0 || b.StreamCount() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("streams left: %d and %d", a.StreamCount(), b.StreamCount())
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCloseEndsAWaitingWrite(t *testing.T) {
	a, b := sessions(t)
	st, _ := pair(t, a, b)
	done := make(chan error, 1)
	go func() {
		_, err := st.Write(make([]byte, 2*StreamWindow))
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrWriteClosed) {
		t.Fatalf("waiting write: %v", err)
	}
}

func TestDeadlines(t *testing.T) {
	a, b := sessions(t)
	st, _ := pair(t, a, b)

	// A waiting read and write end at their deadlines.
	_ = st.SetDeadline(time.Now().Add(30 * time.Millisecond))
	start := time.Now()
	if _, err := st.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read: %v", err)
	}
	_ = st.SetWriteDeadline(time.Now().Add(30 * time.Millisecond))
	n, err := st.Write(make([]byte, 2*StreamWindow))
	if !errors.Is(err, os.ErrDeadlineExceeded) || n == 0 {
		t.Fatalf("write: %d, %v", n, err)
	}
	if waited := time.Since(start); waited > 2*time.Second {
		t.Fatalf("waited %v", waited)
	}

	// A deadline already past fails at once; clearing it lets a read wait,
	// and setting one again wakes it.
	_ = st.SetReadDeadline(time.Now().Add(-time.Second))
	if _, err := st.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("past deadline: %v", err)
	}
	_ = st.SetReadDeadline(time.Time{})
	read := make(chan error, 1)
	go func() {
		_, err := st.Read(make([]byte, 1))
		read <- err
	}()
	select {
	case err := <-read:
		t.Fatalf("read without a deadline returned: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	_ = st.SetReadDeadline(time.Now())
	if err := <-read; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("woken read: %v", err)
	}
}
