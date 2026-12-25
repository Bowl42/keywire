package state

import (
	"context"
	"io"
	"strconv"
	"sync/atomic"
	"testing"

	keywire "github.com/openvandra/keywire/go"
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

// BenchmarkFeedFanOut measures one append reaching n subscribers of a
// feed, end to end over a connection: one op is an Update appending one
// entry, done once every subscriber has received it. With "filtered",
// the feed's filter is asked for every entry and subscriber.
func BenchmarkFeedFanOut(b *testing.B) {
	for _, filtered := range []bool{false, true} {
		for _, n := range []int{1, 16, 256} {
			name := "n=" + strconv.Itoa(n)
			if filtered {
				name += "/filtered"
			}
			b.Run(name, func(b *testing.B) { benchFanOut(b, n, filtered) })
		}
	}
}

func benchFanOut(b *testing.B, n int, filtered bool) {
	f := Feed{Name: "events", Access: Members, MaxEntries: 1 << 16}
	var asked atomic.Int64
	if filtered {
		f.Filter = func(peer keywire.Peer, _ string, e FeedEntry) bool {
			asked.Add(1)
			return len(e.Data) > 0 && e.Data[0] != 'x'
		}
	}
	s := feedState(b, Options{}, f)
	appendTo(b, s, "events", "start")
	// At most 32 subscriptions a member: a connection carries at most 64
	// extension streams.
	w := newWorld(b)
	node := w.start(w.owner("Node"), s)
	var clients []*Client
	for i := 0; i < n; i += 32 {
		m := w.start(w.member("m"+strconv.Itoa(i)), openState(b, Options{}))
		connect(b, m, node)
		clients = append(clients, client(b, m, node))
	}
	got := make([]chan uint64, n)
	for i := range got {
		got[i] = make(chan uint64, 1)
		fs, err := clients[i/32].SubscribeFeed(testCtx(b), "events", nil)
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { _ = fs.Close() })
		go func(ch chan uint64) {
			for {
				batch, err := fs.Next(context.Background())
				if err != nil {
					return
				}
				// Keep only the latest position: the bencher waits for it.
				select {
				case <-ch:
				default:
				}
				ch <- batch.Cursor.Seq
			}
		}(got[i])
	}
	wait := func(seq uint64) {
		for _, ch := range got {
			for at := uint64(0); at < seq; {
				at = <-ch
			}
		}
	}
	wait(1)
	entry := []byte("an entry of some 32 bytes......")
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		if err := s.Update(context.Background(), func(tx Tx) error {
			_, err := tx.Append("events", entry)
			return err
		}); err != nil {
			b.Fatal(err)
		}
		wait(uint64(i) + 2)
	}
	b.StopTimer()
	if filtered {
		b.ReportMetric(float64(asked.Load())/float64(b.N), "filter-calls/op")
	}
}

// BenchmarkCommand sends one small command per iteration, each under a new
// id, from one client: a round trip, a handler's write and its outcome.
func BenchmarkCommand(b *testing.B) {
	node := nodeWith(b, Options{Collections: []Collection{{Name: "counter", Mode: Owned, Access: Members}}}, func(s *State) {
		must(s.Handle("put", func(ctx context.Context, c Call) error {
			return c.Tx.Put("counter", "n", c.Payload)
		}, Members))
	})
	p := newPair(b, node)
	payload := make([]byte, 32)
	b.ResetTimer()
	for range b.N {
		if err := p.cl.Command(testCtx(b), newID(), "put", payload); err != nil {
			b.Fatal(err)
		}
	}
}
