package compress

import (
	"bytes"
	"compress/flate"
	"fmt"
	"math/rand/v2"
	"os"
	"testing"
)

// payloads beside the JSON workloads, as streams of messages.
func incompressible() map[string][][]byte {
	r := rand.New(rand.NewPCG(31, 32))
	rnd := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		return b
	}
	out := map[string][][]byte{}
	// Random, in 16 KiB writes.
	for range 64 {
		out["random"] = append(out["random"], rnd(16<<10))
	}
	// VP9-like: frames of a small fixed header and entropy-coded payload,
	// a key frame every 30, of varying size.
	for i := range 120 {
		n := 2000 + r.IntN(6000)
		if i%30 == 0 {
			n = 40000
		}
		hdr := []byte{0x82, 0x49, 0x83, 0x42, 0x00, byte(i), byte(i >> 8), 0x01}
		out["vp9-like"] = append(out["vp9-like"], append(hdr, rnd(n)...))
	}
	// Already deflated JSON, in 8 KiB writes.
	var z bytes.Buffer
	fw, _ := flate.NewWriter(&z, 9)
	_, _ = fw.Write(bytes.Join(jsonLog(33, 4<<20), nil))
	_ = fw.Close()
	for b := z.Bytes(); len(b) > 0; {
		n := min(len(b), 8192)
		out["deflated"] = append(out["deflated"], b[:n])
		b = b[n:]
	}
	return out
}

// BenchmarkIncompressible writes each payload a message at a time,
// deflating everything or skipping what does not compress: MB/s is the
// CPU it takes, and ratio what it saves on the wire.
func BenchmarkIncompressible(b *testing.B) {
	sets := incompressible()
	for _, w := range workloads() {
		sets[w.name] = w.msgs
	}
	for _, name := range []string{"random", "vp9-like", "deflated", "json-small", "json-4k", "proto-tiny"} {
		msgs := sets[name]
		raw := 0
		for _, m := range msgs {
			raw += len(m)
		}
		for _, skip := range []bool{false, true} {
			mode := "always"
			if skip {
				mode = "skip"
			}
			b.Run(name+"/"+mode, func(b *testing.B) {
				sink := &countSink{}
				w := NewWriter(sink, nil)
				w.noSkip = !skip
				b.SetBytes(int64(raw / len(msgs)))
				in, i := 0, 0
				for b.Loop() {
					m := msgs[i%len(msgs)]
					_, _ = w.Write(m)
					in += len(m)
					i++
				}
				b.ReportMetric(float64(in)/float64(sink.n), "ratio")
			})
		}
	}
}

func TestSkipRatios(t *testing.T) {
	if os.Getenv("KEYWIRE_EXP") == "" {
		t.Skip()
	}
	sets := incompressible()
	for _, w := range workloads() {
		sets[w.name] = w.msgs
	}
	for name, msgs := range sets {
		e := NewEncoder()
		raw, enc := 0, 0
		var firsts []string
		for _, m := range msgs {
			b, _ := e.AppendDeflate(nil, m)
			raw += len(m)
			enc += len(b)
			if raw >= 16<<10 && len(firsts) == 0 {
				firsts = append(firsts, fmt.Sprintf("first 16 KiB %.3f", float64(enc)/float64(raw)))
			}
		}
		fmt.Printf("%-11s whole %.3f  %v\n", name, float64(enc)/float64(raw), firsts)
	}
}
