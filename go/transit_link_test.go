package keywire

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestTransitNestedRecords(t *testing.T) {
	route, _, last := transitFixture(t, testNetwork)
	local, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	tok, err := ticket(NodeID{1}, local.Public, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := testCtx(t)
	if _, err := linkHandshake(ctx, nil, route, local, 0, &tok, true); !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
	for _, mode := range []string{"ticket", "partial", "surplus", "third", "oversize"} {
		t.Run(mode, func(t *testing.T) {
			a, b := net.Pipe()
			defer func() { _ = a.Close(); _ = b.Close() }()
			deadline := time.Now().Add(5 * time.Second)
			_ = a.SetDeadline(deadline)
			_ = b.SetDeadline(deadline)
			expected := tok
			if mode == "ticket" {
				expected[16] ^= 1
			}
			type result struct {
				link *transitLink
				err  error
			}
			ready := make(chan result, 1)
			go func() {
				link, e := linkHandshake(ctx, nestedPath{newFramedStream(b)}, route, last.cfg.Keypair, transitProof, &expected, false)
				if e != nil {
					_ = b.Close()
				}
				ready <- result{link, e}
			}()
			tx, e := linkHandshake(ctx, nestedPath{newFramedStream(a)}, route, local, transitProof, &tok, true)
			rx := <-ready
			if mode == "ticket" {
				if e == nil || !errors.Is(rx.err, ErrRefused) {
					t.Fatal(e, rx.err)
				}
				return
			}
			if e != nil || rx.err != nil {
				t.Fatal(e, rx.err)
			}
			defer func() { _ = tx.Close(); _ = rx.link.Close() }()
			switch mode {
			case "partial":
				if tx.chunk != 16364 {
					t.Fatal(tx.chunk)
				}
				if _, err := tx.Write([]byte{1, 4, 5}); err != nil {
					t.Fatal(err)
				}
				if err := rx.link.status(); err != nil || len(tx.credit) != 1 {
					t.Fatal("early credit", err)
				}
				var tail [2]byte
				if _, err := io.ReadFull(rx.link, tail[:]); err != nil || tail != [2]byte{4, 5} {
					t.Fatal(tail, err)
				}
				waitFor(t, "returned credit", func() bool { return len(tx.credit) == 0 })
				return
			case "surplus":
				if err := tx.frame(nil); err != nil {
					t.Fatal(err)
				}
			case "third":
				for range 3 {
					if err := tx.frame([]byte{1}); err != nil {
						t.Fatal(err)
					}
				}
			case "oversize":
				if err := tx.frame(bytes.Repeat([]byte{1}, tx.chunk+1)); !errors.Is(err, ErrRefused) {
					t.Fatal(err)
				}
				return
			}
			select {
			case <-rx.link.done:
			case <-time.After(time.Second):
				t.Fatal("invalid record left link open")
			}
		})
	}
}
