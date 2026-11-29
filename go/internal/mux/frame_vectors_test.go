package mux

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// frameVectors are the frames every implementation decodes alike.
type frameVectors struct {
	Valid []struct {
		Hex    string
		Type   frameType
		Stream uint64
		N      uint64
		Data   *string
	}
	Malformed []struct{ Hex, Why string }
}

func TestFrameVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../testdata/vectors/mux/frames.json")
	if err != nil {
		t.Fatal(err)
	}
	var v frameVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Valid {
		b, _ := hex.DecodeString(c.Hex)
		f, rest, err := parseFrame(b)
		if err != nil || len(rest) != 0 || f.typ != c.Type || f.stream != c.Stream || f.n != c.N {
			t.Errorf("%s: %+v rest %x, %v", c.Hex, f, rest, err)
			continue
		}
		if c.Data != nil {
			want, _ := hex.DecodeString(*c.Data)
			if !bytes.Equal(f.data, want) {
				t.Errorf("%s: data %x", c.Hex, f.data)
			}
		}
		if again := appendFrame(nil, f); !bytes.Equal(again, b) {
			t.Errorf("%s: encodes as %x", c.Hex, again)
		}
	}
	for _, c := range v.Malformed {
		b, _ := hex.DecodeString(c.Hex)
		var err error
		for len(b) > 0 && err == nil {
			_, b, err = parseFrame(b)
		}
		if err == nil {
			t.Errorf("%s (%s) accepted", c.Hex, c.Why)
		}
	}
}

// A WINDOW that would carry the credit past its maximum is refused, also
// where the sum would wrap around.
func TestWindowBeyondMaximum(t *testing.T) {
	for _, n := range []uint64{MaxVarint, MaxConnWindow - ConnWindow + 1} {
		a, _ := sessions(t)
		a.mu.Lock()
		err := a.handleLocked(frame{typ: frameWindow, stream: 0, n: n})
		a.mu.Unlock()
		if err == nil {
			t.Errorf("connection window %d taken", n)
		}
	}
	a, _ := sessions(t)
	st, err := a.OpenStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	err = a.handleLocked(frame{typ: frameWindow, stream: st.id, n: MaxVarint})
	a.mu.Unlock()
	if err == nil {
		t.Error("stream window beyond maximum taken")
	}
}
