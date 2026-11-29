package compress

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"testing"
)

const encodePath = "../../../testdata/vectors/compress/encode.json"

// encodeCase is one direction of a stream as the encoder writes it: each
// message one block, the encoder reset first with the last 32 KiB of what
// it wrote before the messages listed in resets, and the messages listed
// in fast made with its fast path.
type encodeCase struct {
	Name     string   `json:"name"`
	Messages []string `json:"messages"`
	Resets   []int    `json:"resets,omitempty"`
	Fast     []int    `json:"fast,omitempty"`
	Blocks   []string `json:"blocks"`
}

func encodeCases() []encodeCase {
	r := rand.New(rand.NewPCG(11, 12))
	var cases []encodeCase
	add := func(name string, msgs [][]byte, resets []int, fast ...int) {
		c := encodeCase{Name: name, Resets: resets, Fast: fast}
		e := NewEncoder()
		var sent []byte
		reset, quick := map[int]bool{}, map[int]bool{}
		for _, i := range resets {
			reset[i] = true
		}
		for _, i := range fast {
			quick[i] = true
		}
		for i, m := range msgs {
			if reset[i] {
				e.Reset(sent)
			}
			appendBlock := e.AppendDeflate
			if quick[i] {
				appendBlock = e.AppendDeflateFast
			}
			b, err := appendBlock(nil, m)
			if err != nil {
				panic(err)
			}
			c.Messages = append(c.Messages, hex.EncodeToString(m))
			c.Blocks = append(c.Blocks, hex.EncodeToString(b))
			sent = append(sent, m...)
		}
		cases = append(cases, c)
	}
	add("small JSON messages", jsonLog(21, 5000), nil)
	add("small JSON messages, reset as after handoffs", jsonLog(22, 5000), []int{5, 6, 20, 31})
	add("protobuf-like messages", protoLike(23, 2000), nil)
	add("4 KiB JSON messages", regroup(jsonLog(24, 13_000), 4096), []int{2})
	var rnd [][]byte
	for range 3 {
		b := make([]byte, 1+r.IntN(1500))
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		rnd = append(rnd, b)
	}
	add("random bytes", rnd, nil)
	add("single bytes", [][]byte{{0}, {0}, {'a'}, {255}, {'a'}}, []int{3})
	add("a run of one byte", [][]byte{bytes.Repeat([]byte{'x'}, 9000), []byte("x")}, nil)
	big := bytes.Join(jsonLog(25, 40_000), nil)
	add("JSON past the window, then reset", [][]byte{big[:36_000], big[36_000:]}, []int{1})
	var blocks [][]byte
	for b := bytes.Join(jsonLog(26, 300_000), nil); len(b) > 0; {
		n := min(len(b), MaxBlock)
		blocks, b = append(blocks, b[:n]), b[n:]
	}
	add("64 KiB JSON blocks, fast and not", blocks, []int{3}, 0, 1, 3)
	add("4 KiB JSON messages, fast", regroup(jsonLog(27, 13_000), 4096), nil, 0, 1, 2)
	runs := [][]byte{bytes.Repeat([]byte("ab"), 20_000), bytes.Repeat([]byte{'z'}, 40_000), rnd[0]}
	add("runs and random bytes, fast", runs, nil, 0, 1, 2)
	return cases
}

func TestEncodeVectors(t *testing.T) {
	cases := encodeCases()
	if os.Getenv("KEYWIRE_WRITE_VECTORS") != "" {
		b, err := json.MarshalIndent(map[string]any{
			"description": "The deflate encoder's blocks (spec/compression.md, informative): every implementation of keywire's encoder writes these bytes, each message one block, resetting with the last 32 KiB written before each message in resets, and making each message in fast with its fast path.",
			"cases":       cases,
		}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(encodePath, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(encodePath)
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Cases []encodeCase }
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) != len(cases) {
		t.Fatalf("%d cases in the file, %d made", len(f.Cases), len(cases))
	}
	for i, c := range f.Cases {
		if fmt.Sprint(c) != fmt.Sprint(cases[i]) {
			t.Errorf("%s: the encoder writes other bytes", c.Name)
		}
		var wire []byte
		var want []byte
		for j := range c.Blocks {
			b, _ := hex.DecodeString(c.Blocks[j])
			m, _ := hex.DecodeString(c.Messages[j])
			wire, want = append(wire, b...), append(want, m...)
		}
		if got, err := decodeAll(wire); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: does not decode: %v", c.Name, err)
		}
	}
}
