package sqlitestore

import (
	"context"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/state"
)

// feedState is a State over a SQLite store with one feed and one
// collection.
func feedState(b *testing.B, maxEntries int) *state.State {
	s, _ := newStore(b)
	st, err := state.Open(b.Context(), state.Options{
		Store:       s,
		Collections: []state.Collection{{Name: "tasks", Mode: state.Owned, Access: state.Members}},
		Feeds:       []state.Feed{{Name: "events", Access: state.Members, MaxEntries: maxEntries}},
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = st.Close() })
	return st
}

// BenchmarkUpdatePut is the baseline: one durable Update writing one row.
func BenchmarkUpdatePut(b *testing.B) {
	st := feedState(b, 0)
	data := []byte("an application row of moderate size, some 64 bytes in all......")
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		i++
		if err := st.Update(b.Context(), func(tx state.Tx) error {
			return tx.Put("tasks", fmt.Sprintf("t%d", i%100), data)
		}); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkUpdatePutAndAppend writes one row and appends one entry in the
// same durable Update, the feed trimmed to its last 1000 entries in it:
// what an entry costs beside the state change it records.
func BenchmarkUpdatePutAndAppend(b *testing.B) {
	st := feedState(b, 1000)
	data := []byte("an application row of moderate size, some 64 bytes in all......")
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		i++
		if err := st.Update(b.Context(), func(tx state.Tx) error {
			if err := tx.Put("tasks", fmt.Sprintf("t%d", i%100), data); err != nil {
				return err
			}
			_, err := tx.Append("events", data)
			return err
		}); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkAppend100InOneUpdate appends 100 entries in one Update, past
// the feed's 1000 kept once warm: the cost of an append and its trim
// apart from the commit's.
func BenchmarkAppend100InOneUpdate(b *testing.B) {
	st := feedState(b, 1000)
	data := []byte("an application row of moderate size, some 64 bytes in all......")
	b.ReportAllocs()
	for b.Loop() {
		if err := st.Update(b.Context(), func(tx state.Tx) error {
			for range 100 {
				if _, err := tx.Append("events", data); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkFeedReadFanOut is what a Node does, without the feed's tail in
// memory, for n subscribers following a SQLite-kept feed at its head when one entry is appended: each reads
// the page after its cursor from the store, concurrently, as each
// subscription woken does. One op is the append and every read.
func BenchmarkFeedReadFanOut(b *testing.B) {
	for _, n := range []int{1, 16, 256} {
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			st := feedState(b, 1000)
			data := []byte("an entry of some 32 bytes......")
			var cur state.FeedCursor
			b.ReportAllocs()
			for b.Loop() {
				if err := st.Update(b.Context(), func(tx state.Tx) error {
					_, err := tx.Append("events", data)
					return err
				}); err != nil {
					b.Fatal(err)
				}
				from := cur
				var wg sync.WaitGroup
				for range n {
					wg.Go(func() {
						if _, err := st.ReadFeed(b.Context(), "events", &from, 64); err != nil {
							b.Error(err)
						}
					})
				}
				wg.Wait()
				bt, err := st.ReadFeed(b.Context(), "events", &from, 64)
				if err != nil {
					b.Fatal(err)
				}
				cur = bt.Cursor
			}
		})
	}
}

// BenchmarkFeedFanOut measures one append, in a durable Update on a
// SQLite store, reaching n subscribers over keywire connections, end to
// end: one op is the Update and every subscriber's receipt of the entry.
// Subscribers at the head are served from the feed's tail in memory, not
// each from the store.
func BenchmarkFeedFanOut(b *testing.B) {
	for _, n := range []int{1, 16, 256} {
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			st := feedState(b, 1000)
			clients := fanOutNet(b, st, (n+31)/32)
			got := make([]chan uint64, n)
			for i := range got {
				got[i] = make(chan uint64, 1)
				fs, err := clients[i/32].SubscribeFeed(b.Context(), "events", nil)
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
						select {
						case at = <-ch:
						case <-time.After(20 * time.Second):
							b.Fatal("a subscriber fell silent")
						}
					}
				}
			}
			data := []byte("an entry of some 32 bytes......")
			appendOne := func() {
				if err := st.Update(context.Background(), func(tx state.Tx) error {
					_, err := tx.Append("events", data)
					return err
				}); err != nil {
					b.Fatal(err)
				}
			}
			appendOne()
			wait(1)
			b.ReportAllocs()
			seq := uint64(1)
			for b.Loop() {
				appendOne()
				seq++
				wait(seq)
			}
		})
	}
}

// fanOutNet serves st from a Node and returns clients of it from members
// apart, each its own connection.
func fanOutNet(b *testing.B, st *state.State, members int) []*state.Client {
	signer := keywire.NewSigner([32]byte{7})
	network := keywire.GenesisNetwork(signer.Public())
	roster, err := keywire.OpenRoster(network, keywire.MemoryRosterStore(), time.Now)
	if err != nil {
		b.Fatal(err)
	}
	nodeKey, _ := keywire.GenerateKeypair()
	if err := roster.Grant(signer, keywire.Grant{Kind: keywire.GrantOwnerAdd, Signing: signer.Public(), Noise: nodeKey.Public, Node: keywire.NodeID{1}, Name: "Node"}); err != nil {
		b.Fatal(err)
	}
	secret := filepath.Join(b.TempDir(), "secret")
	start := func(kp keywire.Keypair, cfg keywire.Config) (*keywire.Network, string) {
		cfg.App, cfg.Network, cfg.Keypair, cfg.Roster, cfg.LoopbackSecretFile = "bench", network, kp, roster, secret
		n, err := keywire.New(cfg)
		if err != nil {
			b.Fatal(err)
		}
		srv := httptest.NewServer(n)
		b.Cleanup(func() { _ = n.Close(); srv.Close() })
		return n, "ws" + strings.TrimPrefix(srv.URL, "http")
	}
	_, url := start(nodeKey, keywire.Config{Signer: signer, Extensions: []keywire.Extension{st.Extension()}})
	var clients []*state.Client
	for i := range members {
		kp, _ := keywire.GenerateKeypair()
		if err := roster.Grant(signer, keywire.Grant{Kind: keywire.GrantMember, Noise: kp.Public, Name: fmt.Sprintf("m%d", i), Expires: time.Now().Add(time.Hour)}); err != nil {
			b.Fatal(err)
		}
		ms, err := state.NewMemStore(state.MemLimits{})
		if err != nil {
			b.Fatal(err)
		}
		mst, err := state.Open(b.Context(), state.Options{Store: ms})
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { _ = mst.Close() })
		n, _ := start(kp, keywire.Config{Extensions: []keywire.Extension{mst.Extension()}})
		if err := n.Connect(b.Context(), url, nodeKey.Public); err != nil {
			b.Fatal(err)
		}
		cl, err := state.NewClient(state.ForPeer(n, nodeKey.Public), state.ClientOptions{})
		if err != nil {
			b.Fatal(err)
		}
		clients = append(clients, cl)
	}
	return clients
}
