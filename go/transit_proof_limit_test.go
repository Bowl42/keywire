package keywire

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Bowl42/keywire/go/internal/domain"
	"github.com/Bowl42/keywire/go/internal/guest"
	"github.com/Bowl42/keywire/go/internal/roster"
	"github.com/Bowl42/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

const proofTooLarge = "keywire: refused: transit proof exceeds 16384 bytes"

// recordsHello is a RelayHello whose encoded size is exactly size bytes.
func recordsHello(t *testing.T, size int) *wirepb.RelayHello {
	t.Helper()
	for n := max(size-6, 0); n <= size; n++ {
		h := &wirepb.RelayHello{Records: [][]byte{make([]byte, n)}}
		if proto.Size(h) == size {
			return h
		}
	}
	t.Fatal("no hello of size", size)
	return nil
}

func proofLinks(t *testing.T) (tx, rx *transitLink) {
	t.Helper()
	route, _, last := transitFixture(t, testNetwork)
	local, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	tok, err := ticket(NodeID{1}, local.Public, false)
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	deadline := time.Now().Add(10 * time.Second)
	_ = a.SetDeadline(deadline)
	_ = b.SetDeadline(deadline)
	ctx := testCtx(t)
	type result struct {
		link *transitLink
		err  error
	}
	ready := make(chan result, 1)
	go func() {
		link, e := linkHandshake(ctx, nestedPath{newFramedStream(b)}, route, last.cfg.Keypair, transitProof, &tok, false)
		ready <- result{link, e}
	}()
	tx, err = linkHandshake(ctx, nestedPath{newFramedStream(a)}, route, local, transitProof, &tok, true)
	r := <-ready
	if err != nil || r.err != nil {
		t.Fatal(err, r.err)
	}
	t.Cleanup(func() { _ = tx.Close(); _ = r.link.Close() })
	return tx, r.link
}

func TestTransitProofBoundary(t *testing.T) {
	for _, size := range []int{16, 16364, 16365, 16383, 16384} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			tx, rx := proofLinks(t)
			hello := recordsHello(t, size)
			done := make(chan error, 1)
			go func() {
				b, err := newFramedStream(rx).readLimited(context.Background(), func() []byte { return nil }, transitChunk)
				if err == nil && len(b) != size {
					err = errors.New("short proof")
				}
				if err == nil {
					err = rx.reply(nil)
				}
				done <- err
			}()
			if err := tx.prove(testCtx(t), hello); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("16385", func(t *testing.T) {
		tx, rx := proofLinks(t)
		err := tx.prove(testCtx(t), recordsHello(t, 16385))
		if !errors.Is(err, ErrRefused) || err.Error() != proofTooLarge {
			t.Fatal(err)
		}
		if len(tx.credit) != 0 || len(rx.in) != 0 {
			t.Fatal("a frame was written")
		}
	})
}

// paddedShare signs an anonymous share by the fixture's Node whose chain is
// padded with NODE records until the hello is exactly size bytes.
func paddedShare(t *testing.T, f *revFixture, anon Keypair, size int) []byte {
	t.Helper()
	network := [32]byte(f.cfg.Network)
	priv := f.cfg.Signer.private
	pub := [32]byte(f.cfg.Signer.Public())
	base := f.cfg.Roster.Credentials(f.cfg.Keypair.Public)
	nodeRecord := func(name, meta, endpoints int, full bool) []byte {
		p := &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_NODE, Seq: uint64(time.Now().UnixMilli()), Name: strings.Repeat("N", name)}
		if meta > 0 {
			p.Meta = make([]byte, meta)
		}
		for i := range endpoints {
			{
				p.Endpoints = append(p.Endpoints, fmt.Sprintf("wss://h%d.example/", i)+strings.Repeat("p", 128-len("wss://h0.example/")))
			}
		}
		for i := range 2 {
			if full {
				p.Relays = append(p.Relays, fmt.Sprintf("wss://r%d.relay/", i)+strings.Repeat("p", 128-len("wss://r0.relay/")))
			}
		}
		r, err := roster.Sign(priv, network, p)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	full := nodeRecord(64, 256, 3, false)
	build := func(pad, name, meta, endpoints int) ([]byte, int) {
		chain := append([][]byte{}, base...)
		for range pad {
			chain = append(chain, full)
		}
		chain = append(chain, nodeRecord(name, meta, endpoints, false))
		p := &wirepb.TokenPayload{Kind: wirepb.TokenKind_TOKEN_KIND_SHARE, ShareId: make([]byte, 16), NodeId: []byte{90, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, Grantee: anon.Public[:], Grant: make([]byte, 4096), Anonymous: true}
		p.ShareId[0] = 1
		for i := range p.Grant {
			p.Grant[i] = 'g'
		}
		payload, err := proto.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := roster.SignBytes(priv, guest.Message(network, payload))
		if err != nil {
			t.Fatal(err)
		}
		env := append(append([]byte{roster.Version}, pub[:]...), append(sig, payload...)...)
		w := &wirepb.Token{Envelope: env, Chain: chain}
		raw, err := proto.Marshal(w)
		if err != nil {
			t.Fatal(err)
		}
		return raw, proto.Size(&wirepb.RelayHello{Guest: guestHello(Config{Domain: domain.Choose(nil), App: testApp, Keypair: anon, Limits: DefaultLimits()}, w)})
	}
	pad := 0
	for ; pad < 13; pad++ {
		if _, got := build(pad+1, 1, 0, 0); got > size {
			break
		}
	}
	_, floor := build(pad, 1, 0, 0)
	for endpoints := max((size-floor)/131-1, 0); endpoints <= 6; endpoints++ {
		for name := 1; name <= 64; name++ {
			for meta := 0; meta <= 256; meta++ {
				raw, got := build(pad, name, meta, endpoints)
				if got == size {
					return raw
				}
				if got > size {
					break
				}
			}
		}
	}
	t.Fatal("cannot size the padded share", size)
	return nil
}

func TestTransitProofLimitEndToEnd(t *testing.T) {
	var route Corridor
	var first, last *Relay
	f := newRevFixture(t, func(cfg *Config) {
		route, first, last = transitFixture(t, cfg.Network)
		cfg.Transit = &route
		cfg.Relays = func() []string { return []string{route.Last.URL} }
		cfg.GuestRosters, cfg.OnGuestRosterError, cfg.AnonymousGuestsOnly = nil, nil, true
	})
	waitFor(t, "guest destination", func() bool {
		last.mu.Lock()
		defer last.mu.Unlock()
		s := last.nodes[relayNode{route.Network, NodeID{90}}]
		return s != nil && s.transit
	})
	idle := func() {
		for _, r := range []*Relay{first, last} {
			waitFor(t, "no reservation", func() bool {
				r.mu.Lock()
				defer r.mu.Unlock()
				return len(r.transit.active) == 0
			})
		}
	}
	for _, size := range []int{16365, 16384, 16385} {
		anon := guestKey(byte(size))
		share := paddedShare(t, f, anon, size)
		c, err := DialAnonymousTransit(testCtx(t), testApp, route, f.cfg.Keypair.Public, anon, share)
		if size == 16385 {
			if !errors.Is(err, ErrRefused) || err.Error() != proofTooLarge {
				t.Fatal(size, err)
			}
		} else if err != nil {
			t.Fatal(size, err)
		} else {
			_ = c.Close()
		}
		idle()
	}
}
