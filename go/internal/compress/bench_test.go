package compress

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

// Synthetic workloads: a conversation log streamed as many small JSON
// messages; the same log in 4 KiB messages; tiny protobuf-like records.

var words = strings.Fields(`the a to of and in is it that for on with as this be are you function return error value file line test go type string int data stream message chunk buffer read write open close config limit default window session peer key node relay path frame record handler context result status request response json proto field index count size bytes const var if else for range nil true false import package struct interface method call client server connect accept dial timeout retry`)

func jsonLog(seed uint64, total int) [][]byte {
	r := rand.New(rand.NewPCG(seed, 1))
	z := rand.NewZipf(r, 1.2, 2, uint64(len(words)-1))
	text := func(n int) string {
		var b strings.Builder
		for b.Len() < n {
			b.WriteString(words[z.Uint64()])
			b.WriteByte(' ')
		}
		return b.String()
	}
	var docs []string
	var msgs [][]byte
	size, seq := 0, 0
	add := func(format string, a ...any) {
		m := fmt.Appendf(nil, format, a...)
		msgs = append(msgs, m)
		size += len(m)
	}
	for size < total {
		switch k := r.IntN(10); {
		case k < 7:
			for range 20 + r.IntN(180) {
				seq++
				add(`{"type":"delta","session":"6f1c2a9e0b7d4c3f","seq":%d,"role":"assistant","text":%q}`, seq, text(4+r.IntN(40)))
			}
		case k < 9:
			seq++
			add(`{"type":"tool_call","session":"6f1c2a9e0b7d4c3f","seq":%d,"name":"read_file","args":{"path":"/src/%s.go"}}`, seq, words[z.Uint64()])
			var doc string
			if len(docs) > 0 && r.IntN(3) == 0 {
				doc = docs[r.IntN(len(docs))]
			} else {
				var lines []string
				for range 20 + r.IntN(200) {
					lines = append(lines, strings.Repeat("\t", r.IntN(3))+text(10+r.IntN(60)))
				}
				doc = strings.Join(lines, "\n")
				docs = append(docs, doc)
			}
			seq++
			add(`{"type":"tool_result","session":"6f1c2a9e0b7d4c3f","seq":%d,"output":%q}`, seq, doc)
		default:
			seq++
			add(`{"type":"user","session":"6f1c2a9e0b7d4c3f","seq":%d,"text":%q}`, seq, text(20+r.IntN(300)))
		}
	}
	return msgs
}

// records returns about total bytes of log-like JSON records of about
// 1 KiB each, each with a 4-byte length, as a log read or a collection
// sync sends them (go/compress_bench_test.go bursts the same).
func records(total int) [][]byte {
	r := rand.New(rand.NewPCG(7, 7))
	z := rand.NewZipf(r, 1.2, 2, uint64(len(words)-1))
	var msgs [][]byte
	for size, seq := 0, 0; size < total; seq++ {
		var text strings.Builder
		for n := 700 + r.IntN(500); text.Len() < n; {
			text.WriteString(words[z.Uint64()])
			text.WriteByte(' ')
		}
		body := fmt.Appendf(nil, `{"seq":%d,"ts":%d,"kind":"entry","author":"%08x","text":%q}`, seq, 1700000000000+seq*37, r.Uint32()%64, text.String())
		m := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
		msgs = append(msgs, append(m, body...))
		size += len(m) + len(body)
	}
	return msgs
}

// blocksOf cuts the messages joined into blocks of MaxBlock bytes, as a
// burst of them is sent.
func blocksOf(msgs [][]byte) [][]byte {
	var out [][]byte
	for b := bytes.Join(msgs, nil); len(b) > 0; {
		n := min(len(b), MaxBlock)
		out, b = append(out, b[:n]), b[n:]
	}
	return out
}

func regroup(msgs [][]byte, size int) [][]byte {
	var out [][]byte
	var cur []byte
	for _, m := range msgs {
		cur = append(cur, m...)
		if len(cur) >= size {
			out = append(out, cur)
			cur = nil
		}
	}
	return out
}

func protoLike(seed uint64, total int) [][]byte {
	r := rand.New(rand.NewPCG(seed, 2))
	var out [][]byte
	for size := 0; size < total; {
		b := []byte{0x0a, 16}
		for i := range 16 {
			b = append(b, byte(i*7))
		}
		b = append(b, 0x10)
		b = binary.AppendUvarint(b, uint64(len(out)))
		t := words[r.IntN(20)] + " " + words[r.IntN(len(words))] + " " + words[r.IntN(len(words))]
		b = append(b, 0x1a)
		b = binary.AppendUvarint(b, uint64(len(t)))
		b = append(b, t...)
		out = append(out, b)
		size += len(b)
	}
	return out
}

func workloads() []struct {
	name string
	msgs [][]byte
} {
	log := jsonLog(1, 4<<20)
	return []struct {
		name string
		msgs [][]byte
	}{
		{"json-small", log},
		{"json-4k", regroup(log, 4096)},
		{"proto-tiny", protoLike(3, 2<<20)},
	}
}

type countSink struct{ n int }

func (c *countSink) Reserve(int, bool) (bool, error) { return false, nil }
func (c *countSink) WriteReserved(p []byte, _ int) error {
	c.n += len(p)
	return nil
}

// BenchmarkEncode compresses each workload a message at a time, each
// flushed; it reports the ratio, the wire bytes per message and the time
// per message (ns/op is per message).
func BenchmarkEncode(b *testing.B) {
	for _, w := range workloads() {
		raw := 0
		for _, m := range w.msgs {
			raw += len(m)
		}
		for _, mode := range []string{"plain", "deflate", "deflate-no-context"} {
			b.Run(w.name+"/"+mode, func(b *testing.B) {
				sink := &countSink{}
				wr := NewWriter(sink, nil)
				wr.SetCompression(mode != "plain")
				b.SetBytes(int64(raw / len(w.msgs)))
				i := 0
				for b.Loop() {
					if mode == "deflate-no-context" {
						// What compressing each message alone would cost.
						wr = NewWriter(sink, nil)
					}
					_, _ = wr.Write(w.msgs[i%len(w.msgs)])
					i++
				}
				in := 0
				for j := range i {
					in += len(w.msgs[j%len(w.msgs)])
				}
				b.ReportMetric(float64(in)/float64(sink.n), "ratio")
				b.ReportMetric(float64(sink.n)/float64(i), "wireB/msg")
			})
		}
	}
}

// BenchmarkBlocks compresses each workload as a burst of it is sent, in
// blocks of 64 KiB, with lazy matching and with the fast path: MB/s and
// the ratio (wire over data, smaller is better) of each.
func BenchmarkBlocks(b *testing.B) {
	sets := []struct {
		name string
		msgs [][]byte
	}{{"records-1k", records(4 << 20)}}
	for _, w := range workloads() {
		sets = append(sets, struct {
			name string
			msgs [][]byte
		}{w.name, w.msgs})
	}
	for _, w := range sets {
		blocks := blocksOf(w.msgs)
		raw := 0
		for _, bl := range blocks {
			raw += len(bl)
		}
		for _, mode := range []string{"lazy", "fast"} {
			b.Run(w.name+"/"+mode, func(b *testing.B) {
				e := NewEncoder()
				appendBlock := e.AppendDeflate
				if mode == "fast" {
					appendBlock = e.AppendDeflateFast
				}
				buf := make([]byte, 0, MaxEncoded(MaxBlock))
				b.SetBytes(int64(raw))
				wire := 0
				for b.Loop() {
					e.Reset(nil)
					wire = 0
					for _, bl := range blocks {
						out, _ := appendBlock(buf[:0], bl)
						wire += len(out)
					}
				}
				b.ReportMetric(float64(wire)/float64(raw), "wire/data")
			})
		}
	}
}

// BenchmarkDecode decodes each workload as written by BenchmarkEncode's
// deflate mode; ns/op is per message.
func BenchmarkDecode(b *testing.B) {
	for _, w := range workloads() {
		var wire bytes.Buffer
		sink := &bufSink{&wire}
		wr := NewWriter(sink, nil)
		raw := 0
		for _, m := range w.msgs {
			_, _ = wr.Write(m)
			raw += len(m)
		}
		b.Run(w.name, func(b *testing.B) {
			b.SetBytes(int64(raw / len(w.msgs)))
			buf := make([]byte, 64<<10)
			var rd *Reader
			n := 0
			for b.Loop() {
				if n%len(w.msgs) == 0 {
					rd = NewReader(bytes.NewReader(wire.Bytes()))
				}
				if _, err := io.ReadFull(rd, buf[:len(w.msgs[n%len(w.msgs)])]); err != nil {
					b.Fatal(err)
				}
				n++
			}
		})
	}
}

type bufSink struct{ *bytes.Buffer }

func (s *bufSink) Reserve(int, bool) (bool, error) { return false, nil }
func (s *bufSink) WriteReserved(p []byte, _ int) error {
	s.Write(p)
	return nil
}

// BenchmarkStdInflate decodes the same with compress/flate, for scale.
func BenchmarkStdInflate(b *testing.B) {
	w := workloads()[0]
	var stream bytes.Buffer
	fw, _ := flate.NewWriter(&stream, 7)
	raw := 0
	for _, m := range w.msgs {
		_, _ = fw.Write(m)
		_ = fw.Flush()
		raw += len(m)
	}
	b.SetBytes(int64(raw / len(w.msgs)))
	buf := make([]byte, 64<<10)
	var fr io.Reader
	n := 0
	for b.Loop() {
		if n%len(w.msgs) == 0 {
			fr = flate.NewReader(bytes.NewReader(stream.Bytes()))
		}
		if _, err := io.ReadFull(fr, buf[:len(w.msgs[n%len(w.msgs)])]); err != nil {
			b.Fatal(err)
		}
		n++
	}
}

// BenchmarkMemory reports what one direction of a compressed stream holds:
// its encoder and its decoder, after one message (B/op).
func BenchmarkMemory(b *testing.B) {
	msg := jsonLog(1, 1000)[0]
	b.Run("encoder", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			wr := NewWriter(&countSink{}, nil)
			_, _ = wr.Write(msg)
		}
	})
	var wire bytes.Buffer
	_, _ = NewWriter(&bufSink{&wire}, nil).Write(msg)
	b.Run("decoder", func(b *testing.B) {
		b.ReportAllocs()
		buf := make([]byte, len(msg))
		for b.Loop() {
			rd := NewReader(bytes.NewReader(wire.Bytes()))
			_, _ = io.ReadFull(rd, buf)
		}
	})
}

// BenchmarkSwap measures taking an encoder up again for a stream from its
// last 32 KiB of data (a dictionary): what an encoder shared between
// streams would cost on each change of hands, for one small message.
func BenchmarkSwap(b *testing.B) {
	msgs := jsonLog(1, 1<<20)
	var hist []byte
	for _, m := range msgs {
		hist = append(hist, m...)
	}
	hist = hist[len(hist)-Window:]
	msg := msgs[len(msgs)/2]
	b.Run("dict", func(b *testing.B) {
		b.ReportAllocs()
		var n int
		for b.Loop() {
			var out bytes.Buffer
			w, _ := flate.NewWriterDict(&out, 7, hist)
			_, _ = w.Write(msg)
			_ = w.Flush()
			n = out.Len()
		}
		b.ReportMetric(float64(n-4), "wireB/msg")
	})
	b.Run("kept", func(b *testing.B) {
		var out bytes.Buffer
		w, _ := flate.NewWriterDict(&out, 7, hist)
		b.ReportAllocs()
		i := 0
		for b.Loop() {
			_, _ = w.Write(msgs[i%len(msgs)])
			_ = w.Flush()
			i++
		}
		b.ReportMetric(float64(out.Len()-4*i)/float64(i), "wireB/msg")
	})
	b.Run("fresh", func(b *testing.B) {
		b.ReportAllocs()
		var n int
		for b.Loop() {
			var out bytes.Buffer
			w, _ := flate.NewWriter(&out, 7)
			_, _ = w.Write(msg)
			_ = w.Flush()
			n = out.Len()
		}
		b.ReportMetric(float64(n-4), "wireB/msg")
	})
}

// BenchmarkInterleaved: 20 streams writing in bursts of 10 to 50 small
// JSON messages, three of them taking most bursts, sharing one budget.
// It reports the ratio, the bytes held once the streams went idle, and
// the time per message (ns/op), gaps between bursts excluded.
func BenchmarkInterleaved(b *testing.B) {
	const streams, bursts = 20, 400
	logs := make([][][]byte, streams)
	for i := range logs {
		logs[i] = jsonLog(uint64(10+i), 400_000)
	}
	for _, c := range []struct {
		name  string
		limit int
		idle  time.Duration
		gap   time.Duration
	}{
		{"live, no budget", 0, 0, 0},
		{"1 MiB", 1 << 20, 0, 0},
		{"4 MiB", 4 << 20, 0, 0},
		{"4 MiB, no idle release, 3ms gaps", 4 << 20, 0, 3 * time.Millisecond},
		{"4 MiB, idle 2ms, 3ms gaps", 4 << 20, 2 * time.Millisecond, 3 * time.Millisecond},
	} {
		b.Run(c.name, func(b *testing.B) {
			var raw, wire, msgs int
			var held int
			for b.Loop() {
				r := rand.New(rand.NewPCG(1, 1))
				var budget *Budget
				if c.limit > 0 {
					budget = NewBudget(c.limit, c.idle)
				}
				sinks := make([]*countSink, streams)
				ws := make([]*Writer, streams)
				pos := make([]int, streams)
				for i := range ws {
					sinks[i] = &countSink{}
					ws[i] = NewWriter(sinks[i], budget)
				}
				for range bursts {
					s := r.IntN(streams)
					if r.IntN(10) < 7 {
						s = r.IntN(3)
					}
					for range 10 + r.IntN(41) {
						m := logs[s][pos[s]%len(logs[s])]
						pos[s]++
						_, _ = ws[s].Write(m)
						raw += len(m)
						msgs++
					}
					if c.gap > 0 {
						b.StopTimer()
						time.Sleep(c.gap)
						b.StartTimer()
					}
				}
				b.StopTimer()
				if budget != nil {
					time.Sleep(4 * c.idle)
					held = budget.Used()
				} else {
					held = streams * EncoderBytes
				}
				for i, w := range ws {
					wire += sinks[i].n
					w.Close()
				}
				b.StartTimer()
			}
			b.ReportMetric(float64(raw)/float64(wire), "ratio")
			b.ReportMetric(float64(held)/1024, "heldKiB")
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(msgs), "ns/msg")
		})
	}
}
