package compress

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"runtime"
	"testing"
	"time"
)

// ownBlock frames d's block of data as AppendDeflate does, or with fast
// as AppendDeflateFast does.
func ownBlock(d *deflater, dst, data []byte, fast bool) []byte {
	body := d.appendBlock(nil, data, fast)
	dst = binary.AppendUvarint(dst, uint64(len(data))*2)
	dst = binary.AppendUvarint(dst, uint64(len(body)))
	return append(dst, body...)
}

// TestDeflaterRoundTrip: what the deflater writes, lazy or fast, block by
// block in one context, our strict reader and compress/flate both decode
// to the data.
func TestDeflaterRoundTrip(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	for round := range 30 {
		d := new(deflater)
		var wire, want []byte
		for range 1 + r.IntN(40) {
			var p []byte
			switch r.IntN(5) {
			case 0:
				p = repetitive(r, 1+r.IntN(20))
			case 1:
				p = repetitive(r, 1+r.IntN(3000))
			case 2:
				p = repetitive(r, 1+r.IntN(MaxBlock))
			case 3:
				p = make([]byte, 1+r.IntN(MaxBlock))
				for i := range p {
					p[i] = byte(r.Uint32())
				}
			default:
				p = bytes.Repeat([]byte{byte(r.Uint32())}, 1+r.IntN(MaxBlock))
			}
			wire = ownBlock(d, wire, p, r.IntN(2) == 0)
			want = append(want, p...)
		}
		got, err := decodeAll(wire)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("round %d: %d of %d bytes: %v", round, len(got), len(want), err)
		}
		if std, ok := decodeStd(wire); !ok || !bytes.Equal(std, want) {
			t.Fatalf("round %d: compress/flate disagrees", round)
		}
	}
}

// TestDeflaterDictionary: reset with the last Window bytes written, the
// deflater continues the receiver's context, lazy or fast.
func TestDeflaterDictionary(t *testing.T) {
	msgs := jsonLog(2, 200_000)
	d := new(deflater)
	var wire, sent []byte
	for i, m := range msgs {
		if i%7 == 0 {
			d.reset(sent)
		}
		wire = ownBlock(d, wire, m, i%3 == 0)
		sent = append(sent, m...)
	}
	got, err := decodeAll(wire)
	if err != nil || !bytes.Equal(got, sent) {
		t.Fatal(len(got), len(sent), err)
	}
}

func FuzzDeflater(f *testing.F) {
	f.Add([]byte("hello hello hello"), uint8(3))
	f.Fuzz(func(t *testing.T, data []byte, cut uint8) {
		if len(data) == 0 || len(data) > MaxBlock {
			return
		}
		for _, fast := range []bool{false, true} {
			d := new(deflater)
			c := int(cut) % len(data)
			var wire []byte
			if c > 0 {
				wire = ownBlock(d, wire, data[:c], fast)
			}
			wire = ownBlock(d, wire, data[c:], !fast)
			got, err := decodeAll(wire)
			if err != nil || !bytes.Equal(got, data) {
				t.Fatal(fast, err)
			}
		}
	})
}

func TestDeflaterNumbers(t *testing.T) {
	if os.Getenv("KEYWIRE_NUMBERS") == "" {
		t.Skip("KEYWIRE_NUMBERS=1 prints the deflater against compress/flate")
	}
	for _, w := range workloads() {
		raw := 0
		for _, m := range w.msgs {
			raw += len(m)
		}
		var out bytes.Buffer
		std, _ := flate.NewWriter(&out, 7)
		t0 := time.Now()
		for _, m := range w.msgs {
			_, _ = std.Write(m)
			_ = std.Flush()
		}
		ds := time.Since(t0)
		stdWire := out.Len() - 4*len(w.msgs)
		fmt.Printf("%-11s std L7 %5.2fx %6.0f ns/msg", w.name,
			float64(raw)/float64(stdWire), float64(ds.Nanoseconds())/float64(len(w.msgs)))
		for _, fast := range []bool{false, true} {
			d := new(deflater)
			own := 0
			buf := make([]byte, 0, MaxBody)
			t0 = time.Now()
			for _, m := range w.msgs {
				own += len(d.appendBlock(buf[:0], m, fast))
			}
			do := time.Since(t0)
			fmt.Printf(" | own fast=%v %5.2fx %6.0f ns/msg", fast,
				float64(raw)/float64(own), float64(do.Nanoseconds())/float64(len(w.msgs)))
		}
		fmt.Println()
		_ = io.Discard
	}
	runtime.GC()
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	keep := make([]*deflater, 50)
	for i := range keep {
		keep[i] = new(deflater)
		keep[i].appendBlock(nil, []byte("x"), false)
	}
	runtime.GC()
	runtime.ReadMemStats(&b)
	runtime.KeepAlive(keep)
	fmt.Printf("own deflater: %d KiB each\n", (b.HeapInuse-a.HeapInuse)/50/1024)
	// Reset with a 32 KiB dictionary.
	hist := bytes.Join(jsonLog(1, 40_000), nil)
	d := new(deflater)
	n := 2000
	t0 := time.Now()
	for range n {
		d.reset(hist)
	}
	fmt.Printf("reset with 32 KiB dictionary: %.1f µs\n", float64(time.Since(t0).Microseconds())/float64(n))
}
