package keywire

import (
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/compress"
)

// compressedBench opens a stream over WebSocket on loopback, compressed
// (as CompressForce has it) or not, and returns both ends.
func compressedBench(b *testing.B, compressed bool) (*Stream, *Stream) {
	return modeBench(b, compressed, CompressForce)
}

// modeBench opens a stream over WebSocket on loopback, asking for
// compression if asked, both devices in mode, and returns both ends.
func modeBench(b *testing.B, asked bool, mode CompressionMode) (*Stream, *Stream) {
	b.Helper()
	server := newDevice(b, testNetwork)
	client := newDevice(b, testNetwork)
	server.net.cfg.Compression, client.net.cfg.Compression = mode, mode
	compressed := asked && mode == CompressForce
	admitKey(b, server.net.cfg.Roster, client.kp.Public)
	c, err := client.net.dial(b.Context(), server.url, server.kp.Public)
	if err != nil {
		b.Fatal(err)
	}
	var opts []StreamOption
	if asked {
		opts = append(opts, WithCompression())
	}
	st, err := c.OpenStream(b.Context(), opts...)
	if err != nil {
		b.Fatal(err)
	}
	if _, err := st.Write([]byte{0}); err != nil {
		b.Fatal(err)
	}
	peer, err := server.net.AcceptStream(b.Context())
	if err != nil {
		b.Fatal(err)
	}
	if _, err := io.ReadFull(peer, make([]byte, 1)); err != nil {
		b.Fatal(err)
	}
	if st.Compressed() != compressed {
		b.Fatal("compression not as asked")
	}
	return st, peer
}

func modes() []struct {
	name       string
	compressed bool
} {
	return []struct {
		name       string
		compressed bool
	}{{"plain", false}, {"deflate", true}}
}

// BenchmarkCompressedSmall writes synthetic 130-byte JSON messages, each
// its own write (and block), end to end: throughput and CPU per message.
func BenchmarkCompressedSmall(b *testing.B) {
	msgs := make([][]byte, 1000)
	for i := range msgs {
		msgs[i] = synthetic(130 + i%7)
	}
	for _, m := range modes() {
		b.Run(m.name, func(b *testing.B) {
			st, peer := compressedBench(b, m.compressed)
			go func() { _, _ = io.Copy(io.Discard, peer) }()
			b.SetBytes(130)
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				if _, err := st.Write(msgs[i%len(msgs)]); err != nil {
					b.Fatal(err)
				}
				i++
			}
		})
	}
}

// BenchmarkCompressedBulk writes 256 KiB of synthetic JSON at a time.
func BenchmarkCompressedBulk(b *testing.B) {
	buf := synthetic(256 << 10)
	for _, m := range modes() {
		b.Run(m.name, func(b *testing.B) {
			st, peer := compressedBench(b, m.compressed)
			go func() { _, _ = io.Copy(io.Discard, peer) }()
			b.SetBytes(int64(len(buf)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := st.Write(buf); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkCompressedLatency echoes one 130-byte message at a time: the
// round trip, a message each way, each compressed and flushed at once.
func BenchmarkCompressedLatency(b *testing.B) {
	msg := synthetic(130)
	for _, m := range modes() {
		b.Run(m.name, func(b *testing.B) {
			st, peer := compressedBench(b, m.compressed)
			go func() {
				buf := make([]byte, len(msg))
				for {
					if _, err := io.ReadFull(peer, buf); err != nil {
						return
					}
					if _, err := peer.Write(buf); err != nil {
						return
					}
				}
			}()
			buf := make([]byte, len(msg))
			var worst time.Duration
			for b.Loop() {
				start := time.Now()
				if _, err := st.Write(msg); err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(st, buf); err != nil {
					b.Fatal(err)
				}
				worst = max(worst, time.Since(start))
			}
			b.ReportMetric(float64(worst.Microseconds()), "worst-µs")
		})
	}
}

// burstMessages returns about total bytes of log-like JSON records of
// about 1 KiB each, each with the 4-byte length a framed message carries.
func burstMessages(total int) [][]byte {
	words := strings.Fields(`the a to of and in is it that for on with as this be are you function return error value file line test go type string int data stream message chunk buffer read write open close config limit default window session peer key node relay path frame record handler context result status request response json proto field index count size bytes`)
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
		m = append(m, body...)
		msgs = append(msgs, m)
		size += len(m)
	}
	return msgs
}

// BenchmarkCompressedBurst writes 22 MB of 1 KiB records back to back,
// each its own write, as a log read or a collection sync sends them, and
// times the burst until the peer has read it all (ns/op is per burst).
func BenchmarkCompressedBurst(b *testing.B) {
	msgs := burstMessages(22 << 20)
	total := 0
	for _, m := range msgs {
		total += len(m)
	}
	for _, m := range modes() {
		b.Run(m.name, func(b *testing.B) {
			st, peer := compressedBench(b, m.compressed)
			b.SetBytes(int64(total))
			buf := make([]byte, 64<<10)
			for b.Loop() {
				done := make(chan error, 1)
				go func() {
					for _, m := range msgs {
						if _, err := st.Write(m); err != nil {
							done <- err
							return
						}
					}
					done <- nil
				}()
				for left := total; left > 0; {
					n, err := peer.Read(buf[:min(len(buf), left)])
					if err != nil {
						b.Fatal(err)
					}
					left -= n
				}
				if err := <-done; err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(b.Elapsed().Milliseconds())/float64(b.N), "ms/burst")
		})
	}
	// Asked for, under CompressAuto: on loopback, not compressed.
	b.Run("deflate-asked-auto-loopback", func(b *testing.B) {
		st, peer := modeBench(b, true, CompressAuto)
		b.SetBytes(int64(total))
		buf := make([]byte, 64<<10)
		for b.Loop() {
			done := make(chan error, 1)
			go func() {
				for _, m := range msgs {
					if _, err := st.Write(m); err != nil {
						done <- err
						return
					}
				}
				done <- nil
			}()
			for left := total; left > 0; {
				n, err := peer.Read(buf[:min(len(buf), left)])
				if err != nil {
					b.Fatal(err)
				}
				left -= n
			}
			if err := <-done; err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(b.Elapsed().Milliseconds())/float64(b.N), "ms/burst")
	})
	// The encoding alone, through the queue a stream writes through: the
	// burst above takes about as long, sending and decoding beside it.
	b.Run("deflate-encode-only", func(b *testing.B) {
		b.SetBytes(int64(total))
		var sink discardSink
		for b.Loop() {
			q := compress.NewQueue(compress.NewWriter(&sink, nil), func() error { return nil })
			for _, m := range msgs {
				if _, err := q.Write(m); err != nil {
					b.Fatal(err)
				}
			}
			if err := q.Flush(); err != nil {
				b.Fatal(err)
			}
			q.Close()
		}
		b.ReportMetric(float64(sink.n)/float64(b.N)/float64(total), "wire/data")
		b.ReportMetric(float64(b.Elapsed().Milliseconds())/float64(b.N), "ms/burst")
	})
}

// discardSink counts the blocks' bytes and drops them.
type discardSink struct{ n int }

func (s *discardSink) Reserve(int, bool) (bool, error) { return false, nil }
func (s *discardSink) WriteReserved(p []byte, _ int) error {
	s.n += len(p)
	return nil
}
