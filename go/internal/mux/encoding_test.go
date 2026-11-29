package mux

import (
	"errors"
	"io"
	"os"
	"testing"
	"time"
)

func encodingSessions(t *testing.T, a, b bool) (*Session, *Session) {
	t.Helper()
	ca, cb := testConfig, testConfig
	ca.ServiceTimeout, cb.ServiceTimeout = 200*time.Millisecond, 200*time.Millisecond
	ca.Encodings, cb.Encodings = a, b
	return sessionsWith(t, ca, cb)
}

func TestEncodingByte(t *testing.T) {
	a, b := encodingSessions(t, true, true)
	for _, enc := range []byte{EncodingNone, EncodingDeflate} {
		for _, service := range []byte{0, 16} {
			if service == 16 {
				b.cfg.Extensions = &ExtensionTable{}
				got := make(chan *Stream, 1)
				b.cfg.Extensions.Set(16, func(_ any, st *Stream) { got <- st })
				st, err := a.OpenEncodedStream(ctx(t), service, enc)
				if err != nil || st.Encoding() != enc {
					t.Fatal(err)
				}
				_, _ = st.Write([]byte("x"))
				peer := <-got
				if peer.Encoding() != enc {
					t.Fatalf("extension stream: encoding %d, want %d", peer.Encoding(), enc)
				}
				buf := make([]byte, 1)
				if _, err := io.ReadFull(peer, buf); err != nil || buf[0] != 'x' {
					t.Fatal(buf, err)
				}
				continue
			}
			st, err := a.OpenEncodedStream(ctx(t), service, enc)
			if err != nil {
				t.Fatal(err)
			}
			peer, err := b.AcceptStream(ctx(t))
			if err != nil || peer.Encoding() != enc {
				t.Fatalf("encoding %d, want %d: %v", peer.Encoding(), enc, err)
			}
			_, _ = st.Write([]byte("hi"))
			buf := make([]byte, 2)
			if _, err := io.ReadFull(peer, buf); err != nil || string(buf) != "hi" {
				t.Fatalf("%q %v", buf, err)
			}
		}
	}
}

// TestEncodingCoreServices: core services never carry an encoding byte.
func TestEncodingCoreServices(t *testing.T) {
	a, b := encodingSessions(t, true, true)
	got := make(chan *Stream, 1)
	b.RegisterService(1, func(st *Stream) { got <- st })
	st, err := a.OpenEncodedStream(ctx(t), 1, EncodingDeflate)
	if err != nil || st.Encoding() != EncodingNone {
		t.Fatal(st.Encoding(), err)
	}
	_, _ = st.Write([]byte{9})
	peer := <-got
	buf := make([]byte, 1)
	if _, err := io.ReadFull(peer, buf); err != nil || buf[0] != 9 {
		t.Fatal(buf, err)
	}
}

// TestEncodingWithout: on a session without Encodings, no stream has an
// encoding byte, whatever is asked.
func TestEncodingWithout(t *testing.T) {
	a, b := encodingSessions(t, false, false)
	st, err := a.OpenEncodedStream(ctx(t), 0, EncodingDeflate)
	if err != nil || st.Encoding() != EncodingNone {
		t.Fatal(st.Encoding(), err)
	}
	peer, err := b.AcceptStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.Write([]byte{1, 2})
	buf := make([]byte, 2)
	if _, err := io.ReadFull(peer, buf); err != nil || buf[0] != 1 || buf[1] != 2 {
		t.Fatal(buf, err)
	}
}

// TestEncodingSplit: the encoding byte may come in a later frame.
func TestEncodingSplit(t *testing.T) {
	a, b := encodingSessions(t, true, true)
	st, err := a.OpenStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.Write([]byte{0})
	time.Sleep(50 * time.Millisecond)
	_, _ = st.Write([]byte{1, 'z'})
	peer, err := b.AcceptStream(ctx(t))
	if err != nil || peer.Encoding() != EncodingDeflate {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(peer, buf); err != nil || buf[0] != 'z' {
		t.Fatal(buf, err)
	}
}

// TestEncodingAwaited: a stream whose encoding byte never comes is
// refused after the service wait, as is one closed after its service.
func TestEncodingAwaited(t *testing.T) {
	a, _ := encodingSessions(t, true, true)
	st, err := a.OpenStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.Write([]byte{0})
	requireReset(t, st)
	st, err = a.OpenStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.Write([]byte{0})
	_ = st.CloseWrite()
	requireReset(t, st)
}

func TestEncodingUnknown(t *testing.T) {
	for _, c := range []struct {
		name   string
		a, b   bool
		prefix []byte
	}{
		{"unknown encoding", true, true, []byte{0, 2}},
		{"encoding 255", true, true, []byte{16, 255}},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, b := encodingSessions(t, c.a, c.b)
			st, err := a.OpenStream(ctx(t))
			if err != nil {
				t.Fatal(err)
			}
			_, _ = st.Write(c.prefix)
			select {
			case <-b.Done():
				if !errors.Is(b.Err(), ErrProtocol) {
					t.Fatal(b.Err())
				}
			case <-time.After(2 * time.Second):
				t.Fatal("no protocol error")
			}
		})
	}
}

// TestReservePatient: a patient reservation waits for its credit past
// the write deadline, until the stream ends.
func TestReservePatient(t *testing.T) {
	a, b := encodingSessions(t, false, false)
	st, err := a.OpenServiceStream(ctx(t), 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.AcceptStream(ctx(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write(make([]byte, StreamWindow-1-10)); err != nil {
		t.Fatal(err)
	}
	_ = st.SetWriteDeadline(time.Now().Add(-time.Second))
	waited := make(chan error, 1)
	go func() {
		_, err := st.Reserve(11, true)
		waited <- err
	}()
	select {
	case err := <-waited:
		t.Fatalf("reserved past the credit: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	st.Reset(1)
	if err := <-waited; err == nil {
		t.Fatal("a reservation outlived the stream")
	}
}

// TestReserve: a reservation waits for credit for the whole of it, takes
// nothing past the deadline unless patient, and gives back what is not
// written.
func TestReserve(t *testing.T) {
	a, b := encodingSessions(t, false, false)
	st, err := a.OpenServiceStream(ctx(t), 0)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := b.AcceptStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	// Leave 10 bytes of stream credit.
	fill := make([]byte, StreamWindow-1-10)
	if _, err := st.Write(fill); err != nil {
		t.Fatal(err)
	}
	_ = st.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := st.Reserve(11, false); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	_ = st.SetWriteDeadline(time.Time{})
	if waited, err := st.Reserve(10, false); err != nil || waited {
		t.Fatal(err)
	}
	if err := st.WriteReserved([]byte("abc"), 10); err != nil {
		t.Fatal(err)
	}
	// 7 bytes were given back.
	if _, err := st.Reserve(7, false); err != nil {
		t.Fatal(err)
	}
	_ = st.WriteReserved(nil, 7)
	// Reading frees credit: a large reservation goes through.
	done := make(chan error, 1)
	go func() {
		// Whether it waits depends on how far the read below got.
		_, err := st.Reserve(70000, false)
		if err == nil {
			err = st.WriteReserved(make([]byte, 70000), 70000)
		}
		done <- err
	}()
	if _, err := io.ReadFull(peer, make([]byte, len(fill)+3+70000)); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
