package state

import (
	"io"
	"strconv"
	"testing"
)

// BenchmarkLogStream measures tailing a log: one small entry per append,
// to one subscriber.
func BenchmarkLogStream(b *testing.B) {
	node, logs := logNode(b, 1<<16, Options{})
	p := newPair(b, node)
	s, err := p.cl.SubscribeLog(testCtx(b), "t", LogFrom{})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if _, err := s.Next(testCtx(b)); err != nil { // the reset
		b.Fatal(err)
	}
	entry := make([]byte, 32)
	b.SetBytes(int64(len(entry)))
	b.ResetTimer()
	go func() {
		for range b.N {
			if err := logs.Append("t", entry); err != nil {
				panic(err)
			}
		}
	}()
	batches := 0
	for got := 0; got < b.N; batches++ {
		batch, err := s.Next(testCtx(b))
		if err != nil {
			b.Fatal(err)
		}
		got += len(batch.Entries)
	}
	b.ReportMetric(float64(b.N)/float64(batches), "entries/batch")
}

// BenchmarkReadBlob reads a 256 MiB blob, streamed, at each chunk size.
func BenchmarkReadBlob(b *testing.B) {
	for _, chunk := range []int{MinChunkSize, 1 << 20, MaxChunkSize} {
		b.Run(strconv.Itoa(chunk>>10)+"KiB", func(b *testing.B) {
			const size = 256 << 20
			src := &genSource{chunk: chunk, size: size}
			node := blobNode(b, Options{Limits: Limits{ChunkSize: chunk}}, func(s *State) { must(s.HandleBlobs("g/", src, Members)) })
			p := newPair(b, node)
			cl := clientOf(b, p, Limits{ChunkSize: chunk})
			b.SetBytes(size)
			b.ResetTimer()
			for range b.N {
				if _, err := cl.ReadBlob(testCtx(b), "g/x", io.Discard, BlobRead{}); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(peakHeap(b)>>20), "MiB-heap")
		})
	}
}

// BenchmarkWriteBlob writes a 256 MiB blob, streamed, at each chunk size.
func BenchmarkWriteBlob(b *testing.B) {
	for _, chunk := range []int{MinChunkSize, 1 << 20, MaxChunkSize} {
		b.Run(strconv.Itoa(chunk>>10)+"KiB", func(b *testing.B) {
			const size = 256 << 20
			p := newPair(b, blobNode(b, Options{Limits: Limits{ChunkSize: chunk}}, func(st *State) { must(st.HandleBlobWrites("u/", discardSink{}, Members)) }))
			cl := clientOf(b, p, Limits{ChunkSize: chunk})
			b.SetBytes(size)
			b.ResetTimer()
			for range b.N {
				if _, err := cl.WriteBlob(testCtx(b), "u/", genReader{}, size); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(peakHeap(b)>>20), "MiB-heap")
		})
	}
}
