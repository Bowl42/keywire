package mux

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// pongsFor reads records from raw until it has n PONGs, and returns their
// payloads in order.
func pongsFor(t *testing.T, raw *pipe, n int) [][]byte {
	t.Helper()
	var got [][]byte
	for len(got) < n {
		rec, err := raw.ReadRecord(ctx(t))
		if err != nil {
			t.Fatalf("after %d of %d pongs: %v", len(got), n, err)
		}
		for len(rec) > 0 {
			f, rest, err := parseFrame(rec)
			if err != nil {
				t.Fatal(err)
			}
			if f.typ == framePong {
				got = append(got, append([]byte(nil), f.data...))
			}
			rec = rest
		}
	}
	return got
}

// A PING that arrives before the reply to the one before it is written is
// answered too: dropping the earlier reply would leave its sender's
// heartbeat to expire as a loss on a healthy path.
func TestPingsReadBeforeTheWriterRunsAreAllAnswered(t *testing.T) {
	local, raw := newPipe()
	s := Prepare(local, testConfig)
	defer s.Close()
	// One record under one hold of the session lock: no writer runs between
	// the two PINGs.
	var record []byte
	want := [][]byte{{1, 1, 1, 1, 1, 1, 1, 1}, {2, 2, 2, 2, 2, 2, 2, 2}}
	for _, p := range want {
		record = appendFrame(record, frame{typ: framePing, data: p})
	}
	if err := s.handleRecord(record); err != nil {
		t.Fatal(err)
	}
	got := pongsFor(t, raw, len(want))
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Fatalf("pong %d answers %x, want %x", i, got[i], want[i])
		}
	}
}

// Pending replies are bounded: a peer that sends more PINGs than the
// heartbeat slots allow gets the latest few answered, in order.
func TestPendingPongsAreBounded(t *testing.T) {
	local, raw := newPipe()
	s := Prepare(local, testConfig)
	defer s.Close()
	var record []byte
	for i := byte(1); i <= 10; i++ {
		record = appendFrame(record, frame{typ: framePing, data: bytes.Repeat([]byte{i}, 8)})
	}
	if err := s.handleRecord(record); err != nil {
		t.Fatal(err)
	}
	got := pongsFor(t, raw, maxPendingPongs)
	for i, g := range got {
		if want := bytes.Repeat([]byte{byte(10 - maxPendingPongs + 1 + i)}, 8); !bytes.Equal(g, want) {
			t.Fatalf("pong %d answers %x, want %x", i, g, want)
		}
	}
	// Nothing else is owed.
	s.mu.Lock()
	owed := s.ctrl.pongN
	s.mu.Unlock()
	if owed != 0 {
		t.Fatalf("%d replies still pending", owed)
	}
}

// TestPongVectors reads the PINGs of each shared vector as one record and
// requires the PONGs it lists, as the TypeScript session does.
func TestPongVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../testdata/vectors/mux/pongs.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Cases []struct {
			Name, Record string
			Pongs        []string
		}
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) == 0 {
		t.Fatal("no pong vectors")
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			local, raw := newPipe()
			s := Prepare(local, testConfig)
			defer s.Close()
			record, err := hex.DecodeString(c.Record)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.handleRecord(record); err != nil {
				t.Fatal(err)
			}
			got := pongsFor(t, raw, len(c.Pongs))
			for i, p := range c.Pongs {
				if hex.EncodeToString(got[i]) != p {
					t.Fatalf("pong %d answers %x, want %s", i, got[i], p)
				}
			}
			s.mu.Lock()
			owed := s.ctrl.pongN
			s.mu.Unlock()
			if owed != 0 {
				t.Fatalf("%d replies still pending", owed)
			}
		})
	}
}
