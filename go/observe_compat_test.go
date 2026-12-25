package keywire

import (
	"context"
	"errors"
	"testing"
	"unsafe"

	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/internal/noise"
	"github.com/openvandra/keywire/go/observe"
	"github.com/openvandra/keywire/go/observe/observetest"
)

type observationHandshakePath []byte

func (p observationHandshakePath) ReadInto(context.Context, []byte) ([]byte, error) { return p, nil }
func (p observationHandshakePath) Write(context.Context, []byte) error              { return nil }
func (p observationHandshakePath) Close() error                                     { return nil }

func TestObservedHandshakeErrorCompatibility(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, tc := range []struct {
			name  string
			first []byte
			class observe.Class
			text  string
			exact bool
		}{
			{"version", []byte{0, patternIK}, observe.ClassProtocol, "keywire: handshake failed: unsupported version", false},
			{"pattern", []byte{wireVersion, 255}, observe.ClassProtocol, "keywire: handshake failed: unsupported pattern", false},
			{"guest", []byte{wireVersion, patternGuest}, observe.ClassRefused, errHandshake.Error(), true},
			{"pair", []byte{wireVersion, patternPair}, observe.ClassRefused, "keywire: handshake failed: no pairing taken", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := new(observetest.Recorder)
				n := &Network{cfg: Config{Observer: r}}
				ctx := context.Background()
				var end observe.EndFunc
				if enabled {
					ctx, end = n.startObserved(ctx, observe.Op{Name: "keywire.accept"})
				}
				_, _, err := acceptHandshake(ctx, ctx, observationHandshakePath(tc.first), Config{}, false)
				if !errors.Is(err, errHandshake) || err.Error() != tc.text {
					t.Fatalf("unexpected error: %v", err)
				}
				if tc.exact && err != errHandshake {
					t.Fatalf("changed error identity: %T", err)
				}
				for _, sentinel := range []error{ErrRefused, ErrIncompatibleVersion, mux.ErrProtocol} {
					if errors.Is(err, sentinel) {
						t.Fatalf("added public error match: %v", sentinel)
					}
				}
				if enabled {
					result := observationEnd(ctx, err)
					if result.Class != tc.class || result.Err != err {
						t.Fatalf("observation: %+v", result)
					}
					end(result)
					if p := r.Problems(false); len(p) != 0 {
						t.Fatal(p)
					}
				}
			})
		}
	}
}

func TestNilForwardObservationAllocationsMatchMain(t *testing.T) {
	f := newForwardFixture(t, nil)
	a, err := f.via.sess.OpenServiceStream(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.requester.sess.AcceptStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a.Reset(CodeCancel)
	b.Reset(CodeCancel)
	// Reuse terminated streams so only the forwarding machinery is measured.
	_ = f.client.net.Close()
	_ = f.a.net.Close()
	_ = f.b.net.Close()
	baseline := testing.AllocsPerRun(100, func() { pipeForwardMainBaseline(f.via, f.requester, a, b, f.a.net.done, nil) })
	actual := testing.AllocsPerRun(100, func() { _, _, _ = f.a.net.pipeForward(f.via, f.requester, a, b) })
	if actual != baseline {
		t.Fatalf("nil observer: %v allocations, main: %v", actual, baseline)
	}
}

// Frozen main implementation: the allocation baseline must not call the observed helper.
func pipeForwardMainBaseline(requester, carrier *Conn, a, b *mux.Stream, done <-chan struct{}, observe func([]byte)) {
	finished := make(chan struct{}, 2)
	copyStream := func(dst, src *mux.Stream) {
		defer func() { finished <- struct{}{} }()
		buf := make([]byte, 32*1024)
		for {
			count, err := src.Read(buf)
			if count > 0 {
				if observe != nil {
					observe(buf[:count])
				}
				if _, writeErr := dst.Write(buf[:count]); writeErr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	go copyStream(a, b)
	go copyStream(b, a)
	remaining := 2
	select {
	case <-finished:
		remaining--
	case <-requester.Done():
	case <-carrier.Done():
	case <-done:
	}
	a.Reset(CodeCancel)
	b.Reset(CodeCancel)
	for range remaining {
		<-finished
	}
}

func TestObservedRelayNoiseErrorCompatibility(t *testing.T) {
	cfg := Config{Keypair: mustKeypair(t, [32]byte{31})}
	hs, err := noise.New(noise.Config{Pattern: noise.XX, Initiator: true, Prologue: relayPrologue(cfg.Network, patternRelay), Static: cfg.Keypair.noise()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hs.WriteMessage(nil); err != nil {
		t.Fatal(err)
	}
	_, original := hs.ReadMessage(nil)
	for _, enabled := range []bool{false, true} {
		r := new(observetest.Recorder)
		n := &Network{cfg: Config{Observer: r}}
		ctx := context.Background()
		var end observe.EndFunc
		if enabled {
			ctx, end = n.startObserved(ctx, observe.Op{Name: "keywire.relay.register"})
		}
		_, got := dialRelayHello(ctx, observationHandshakePath(nil), cfg, cfg.Network, nil)
		if got == nil || got.Error() != original.Error() || errors.Is(got, errHandshake) || errors.Is(got, mux.ErrProtocol) {
			t.Fatalf("got %v, original %v", got, original)
		}
		if enabled {
			result := observationEnd(ctx, got)
			if result.Class != observe.ClassProtocol {
				t.Fatal(result)
			}
			end(result)
			if p := r.Problems(false); len(p) != 0 {
				t.Fatal(p)
			}
		}
	}
}

func TestNilHandshakeObservationAllocations(t *testing.T) {
	ctx := context.Background()
	if got := testing.AllocsPerRun(100, func() {
		_, _, err := acceptGuest(ctx, observationHandshakePath(nil), Config{}, nil)
		if err != errHandshake {
			panic("changed handshake error")
		}
	}); got != 0 {
		t.Fatalf("nil observer refusal allocated %v times", got)
	}
}

// main's buffered answer contains only these fields, without observation state.
func TestForwardAnswerSizeMatchesMain(t *testing.T) {
	type mainAnswer struct {
		via *Conn
		st  *mux.Stream
		err error
	}
	m := mainAnswer{}
	_, _, _ = m.via, m.st, m.err
	if got, want := unsafe.Sizeof(forwardAnswer{}), unsafe.Sizeof(m); got != want {
		t.Fatalf("buffered forward answer grew: %d bytes, main %d", got, want)
	}
}
