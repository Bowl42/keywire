package keywire

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/Bowl42/keywire/go/internal/mux"
)

// Hold a single-site stream across a failed probe or registration.
func (p *transitPair) hold(t *testing.T) func() {
	t.Helper()
	out, err := p.a.OpenStream(testCtx(t), p.key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = out.Close() })
	if _, err = out.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	in, err := p.b.AcceptStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close() })
	return func() {
		t.Helper()
		if p.a.primary(p.key) != p.primary || out.ConnID() != p.primary.id {
			t.Fatal("single-site primary changed")
		}
		if _, err := out.Write([]byte("b")); err != nil {
			t.Fatal(err)
		}
		var buf [2]byte
		if _, err := io.ReadFull(in, buf[:]); err != nil || string(buf[:]) != "ab" {
			t.Fatal("old stream interrupted", err)
		}
	}
}

func TestTransitNoManaged(t *testing.T) {
	p := newTransitPair(t, legacyTarget)
	check := p.hold(t)
	if p.primary.features&featureManaged != 0 {
		t.Fatal("managed unexpectedly negotiated")
	}
	if err := p.a.ProbeTransit(testCtx(t), p.key); !errors.Is(err, ErrUnreachable) {
		t.Fatal("legacy probe", err)
	}
	p.active(t, 0)
	check()
}

// Proxy exactly one service 10 exchange through the production terminal
// handler. Consume its last byte locally so the target sees EOF instead.
func dropRegistrationAck(ctx context.Context, carrier *Conn, st *mux.Stream) error {
	defer func() { _ = st.Close() }()
	inner, err := carrier.openServiceStream(ctx, transitRegistration)
	if err != nil {
		return err
	}
	defer func() { _ = inner.Close() }()
	for _, part := range []struct {
		to, from *mux.Stream
		size     int64
	}{
		{inner, st, 32}, {st, inner, 1}, {inner, st, 1},
	} {
		if _, err := io.CopyN(part.to, part.from, part.size); err != nil {
			return err
		}
	}
	var ack [1]byte
	if _, err := io.ReadFull(inner, ack[:]); err != nil {
		return err
	}
	if ack[0] != 1 {
		return ErrRefused
	}
	return nil
}

func TestTransitRegistrationRetry(t *testing.T) {
	t.Parallel()
	p := newTransitPair(t, delayedTarget)
	check := p.hold(t)
	carrier, s := relayTestConnect(t, p.last, p.b)
	carrier.via, carrier.peer.Key = p.route.Last.URL, p.last.cfg.Keypair.Public
	serve := p.last.registerTransit(s)
	dropped := make(chan error, 1)
	retry := make(chan *mux.Stream, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	// Service callbacks run serially on the mux read loop. The proxy's
	// inner stream is the second open. The third must be an automatic retry.
	opens := 0
	s.conn.registerService(transitRegistration, func(st *mux.Stream) {
		opens++
		switch opens {
		case 1:
			go func() { dropped <- dropRegistrationAck(ctx, carrier, st) }()
			return
		case 3:
			retry <- st
		}
		serve(st)
	})
	p.b.registerTransitTarget(carrier)
	select {
	case err := <-dropped:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	p.last.mu.Lock()
	ready := s.transit
	p.last.mu.Unlock()
	if !ready || p.a.primary(p.key) != p.primary {
		t.Fatal("expected terminal consent and original primary after lost ack")
	}
	t.Log("terminal committed consent, final 01 consumed by proxy, original primary retained")
	var second *mux.Stream
	select {
	case second = <-retry:
	case <-ctx.Done():
		t.Fatal("no automatic registration retry")
	}
	waitFor(t, "registration completion", func() bool {
		p.last.mu.Lock()
		done := s.transit && !s.registering
		p.last.mu.Unlock()
		return done && second.Drained() && carrier.sess.StreamCount() == 0
	})
	if second.Failed() {
		t.Fatal("automatic registration failed")
	}
	t.Log("automatic retry completed on the same carrier")
	p.probe(t)
	check()
}
