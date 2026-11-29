package mux

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"testing"
	"time"
)

// frameSeeds are the shared frame vectors, valid and malformed.
func frameSeeds(f *testing.F) [][]byte {
	f.Helper()
	raw, err := os.ReadFile("../../../testdata/vectors/mux/frames.json")
	if err != nil {
		f.Fatal(err)
	}
	var v frameVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		f.Fatal(err)
	}
	var seeds [][]byte
	for _, c := range v.Valid {
		b, _ := hex.DecodeString(c.Hex)
		seeds = append(seeds, b)
	}
	for _, c := range v.Malformed {
		b, _ := hex.DecodeString(c.Hex)
		seeds = append(seeds, b)
	}
	return seeds
}

// Every frame parseFrame takes is in the one form appendFrame writes, so a
// record that parses re-encodes to itself.
func FuzzParseFrame(f *testing.F) {
	for _, seed := range frameSeeds(f) {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var again []byte
		for rest := b; len(rest) > 0; {
			fr, next, err := parseFrame(rest)
			if err != nil {
				return
			}
			if len(next) >= len(rest) {
				t.Fatalf("parseFrame consumed nothing of %x", rest)
			}
			again = appendFrame(again, fr)
			rest = next
		}
		if !bytes.Equal(again, b) {
			t.Fatalf("record %x re-encodes as %x", b, again)
		}
	})
}

// fuzzEnd is the PING that marks the end of a fuzzed peer's records.
var fuzzEnd = appendFrame(nil, frame{typ: framePing, data: []byte("fuzz end")})

// A Session takes any records a peer sends without panicking, and stays
// bounded: it either answers a PING after them or has failed.
func FuzzSession(f *testing.F) {
	for _, seed := range frameSeeds(f) {
		f.Add(append([]byte{0, byte(len(seed))}, seed...))
	}
	// An OPEN, data on it, a CLOSE and a WINDOW for the connection.
	open := appendFrame(nil, frame{typ: frameOpen, stream: 2})
	data := appendFrame(nil, frame{typ: frameData, stream: 2, data: []byte("hello")})
	closing := appendFrame(nil, frame{typ: frameClose, stream: 2})
	window := appendFrame(nil, frame{typ: frameWindow, stream: 0, n: 1 << 10})
	var seq []byte
	for _, r := range [][]byte{open, data, closing, window} {
		seq = append(append(seq, 0, byte(len(r))), r...)
	}
	f.Add(seq)
	f.Fuzz(func(t *testing.T, b []byte) {
		local, peer := newPipePair(4)
		var services [CoreServices]func(*Stream)
		// A handler hands the stream off, as the read loop requires.
		services[1] = func(st *Stream) { go func() { _, _ = io.Copy(io.Discard, st); _ = st.Close() }() }
		s := New(local, Config{
			Services: services, MaxStreams: 8, AcceptBacklog: 2,
			KeepAlive: time.Hour, Timeout: time.Hour, StallTimeout: time.Second, ServiceTimeout: time.Second,
		})
		defer s.Close()
		go func() {
			for {
				st, err := s.AcceptStream(context.Background())
				if err != nil {
					return
				}
				go func() { _, _ = io.Copy(io.Discard, st); _ = st.Close() }()
			}
		}()
		answered := make(chan struct{})
		go func() {
			for {
				select {
				case r := <-peer.in:
					if bytes.Contains(r, []byte("fuzz end")) {
						close(answered)
						return
					}
				case <-s.Done():
					return
				}
			}
		}()
		send := func(r []byte) bool {
			select {
			case peer.out <- r:
				return true
			case <-s.Done():
				return false
			}
		}
		// Records are two-byte big-endian lengths, each followed by that
		// many bytes, up to MaxRecord.
		for len(b) >= 2 {
			n := min(int(b[0])<<8|int(b[1]), len(b)-2, MaxRecord)
			if !send(append([]byte(nil), b[2:2+n]...)) {
				return
			}
			b = b[2+n:]
		}
		if !send(append([]byte(nil), fuzzEnd...)) {
			return
		}
		select {
		case <-answered:
		case <-s.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("the session neither answered nor failed")
		}
	})
}
