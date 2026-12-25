package state

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/compress"
)

// countedConn counts the bytes a server's connections write.
type countedListener struct {
	net.Listener
	written *atomic.Int64
}

func (l countedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return countedConn{c, l.written}, nil
}

type countedConn struct {
	net.Conn
	written *atomic.Int64
}

func (c countedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.written.Add(int64(n))
	return n, err
}

// startCounted is world.start, counting what the device's server writes.
func (w *world) startCounted(kp keywire.Keypair, st *State, cfg keywire.Config) (*device, *atomic.Int64) {
	t := w.t
	t.Helper()
	cfg.App, cfg.Network, cfg.Keypair, cfg.Roster = testApp, testNetwork, kp, w.roster
	cfg.LoopbackSecretFile = w.secretFile()
	cfg.Extensions = append(cfg.Extensions, st.Extension())
	if role, _, ok := w.roster.Admit(kp.Public); ok && role == keywire.RoleOwner && cfg.Signer.Public() == [32]byte{} {
		cfg.Signer = w.signerOf(kp)
	}
	n, err := keywire.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	written := new(atomic.Int64)
	server := httptest.NewUnstartedServer(n)
	server.Listener = countedListener{server.Listener, written}
	server.Start()
	t.Cleanup(func() { _ = n.Close(); server.Close() })
	return &device{key: kp, net: n, st: st, url: "ws" + strings.TrimPrefix(server.URL, "http")}, written
}

// jsonRow is a synthetic row of a streamed conversation.
func jsonRow(i int) []byte {
	return fmt.Appendf(nil, `{"type":"message","seq":%d,"role":"assistant","text":"part %d of a synthetic reply, repeated as replies are"}`, i, i%11)
}

// sent measures what the Node writes while f runs.
func sent(t *testing.T, written *atomic.Int64, f func()) int64 {
	t.Helper()
	// Let keepalives and earlier traffic settle.
	time.Sleep(20 * time.Millisecond)
	before := written.Load()
	f()
	time.Sleep(20 * time.Millisecond)
	return written.Load() - before
}

const compressRows = 400

// compressNode is a Node with every kind of answer twice, compressed and
// not, and a member connected to it with a Client.
func compressNode(t *testing.T, nodeCfg keywire.Config) (*pair, *atomic.Int64, *MemLogs) {
	t.Helper()
	w := newWorld(t)
	node := openState(t, Options{Collections: []Collection{
		{Name: "zipped", Mode: Owned, Access: Members, Compress: true},
		{Name: "plain", Mode: Owned, Access: Members},
	}})
	logs, err := NewMemLogs(MemLogsLimits{Logs: 4, Entries: 1 << 12, Bytes: 1 << 24}, node.LogChanged)
	if err != nil {
		t.Fatal(err)
	}
	var blob bytes.Buffer
	for i := range compressRows {
		blob.Write(jsonRow(i))
	}
	src := newSource(DefaultLimits().ChunkSize, "zipped/b", blob.Bytes(), "plain/b", blob.Bytes())
	must(node.HandleLogs("zipped/", logs, Members, Compressed()))
	must(node.HandleLogs("plain/", logs, Members))
	must(node.HandleBlobs("zipped/", src, Members, Compressed()))
	must(node.HandleBlobs("plain/", src, Members))
	answer := queryFunc(func(context.Context, keywire.Peer, []byte) ([]byte, error) {
		var b []byte
		for i := range 200 {
			b = append(b, jsonRow(i)...)
		}
		return b, nil
	})
	must(node.HandleQuery("zipped", answer, Members, Compressed()))
	must(node.HandleQuery("plain", answer, Members))
	for _, name := range []string{"zipped", "plain"} {
		var entries [][]byte
		for i := range compressRows {
			entries = append(entries, jsonRow(i))
		}
		if err := logs.Append(name+"/log", entries...); err != nil {
			t.Fatal(err)
		}
	}
	nk, mk := w.owner("Node"), w.member("Phone")
	// Both on this host: loopback, which CompressAuto would not compress.
	nodeCfg.Compression = keywire.CompressForce
	nd, written := w.startCounted(nk, node, nodeCfg)
	p := &pair{w: w, node: nd, member: w.start(mk, openState(t, Options{}), keywire.Config{Compression: keywire.CompressForce})}
	connect(t, p.member, p.node)
	p.cl = client(t, p.member, p.node)
	for _, name := range []string{"zipped", "plain"} {
		kv := []string{}
		for i := range compressRows {
			kv = append(kv, fmt.Sprint(i), string(jsonRow(i)))
		}
		put(t, node, name, kv...)
	}
	return p, written, logs
}

// answers reads each kind of answer of name and returns the bytes the
// Node wrote for it.
func answers(t *testing.T, p *pair, written *atomic.Int64, name string) map[string]int64 {
	t.Helper()
	out := map[string]int64{}
	out["subscribe"] = sent(t, written, func() {
		sub, err := p.cl.Subscribe(testCtx(t), name, nil)
		if err != nil {
			t.Fatal(err)
		}
		for n := 0; n < compressRows; {
			b := next(t, sub)
			n += len(b.Rows)
		}
		_ = sub.Close()
	})
	out["log"] = sent(t, written, func() {
		ls, err := p.cl.SubscribeLog(testCtx(t), name+"/log", LogFrom{})
		if err != nil {
			t.Fatal(err)
		}
		for n := 0; n < compressRows; {
			b, err := ls.Next(testCtx(t))
			if err != nil {
				t.Fatal(err)
			}
			n += len(b.Entries)
		}
		_ = ls.Close()
	})
	out["blob"] = sent(t, written, func() {
		if _, err := p.cl.ReadBlob(testCtx(t), name+"/b", io.Discard, BlobRead{}); err != nil {
			t.Fatal(err)
		}
	})
	out["query"] = sent(t, written, func() {
		if _, err := p.cl.Query(testCtx(t), name, nil); err != nil {
			t.Fatal(err)
		}
	})
	return out
}

// TestStateCompression: what a Node declares compressed goes compressed,
// what it does not goes plain, though the client asks for compression on
// every stream that may carry it.
func TestStateCompression(t *testing.T) {
	p, written, _ := compressNode(t, keywire.Config{})
	zipped := answers(t, p, written, "zipped")
	plain := answers(t, p, written, "plain")
	for kind := range plain {
		t.Logf("%s: plain %d bytes, compressed %d (%.1fx)", kind, plain[kind], zipped[kind], float64(plain[kind])/float64(zipped[kind]))
		if zipped[kind]*3 > plain[kind] {
			t.Errorf("%s: compressed %d bytes, plain %d", kind, zipped[kind], plain[kind])
		}
	}
}

// TestStateCompressionWithout: a Node stating no compression sends every
// answer plain, declared or not.
func TestStateCompressionWithout(t *testing.T) {
	p, written, _ := compressNode(t, keywire.Config{DisableCompression: true})
	zipped := answers(t, p, written, "zipped")
	plain := answers(t, p, written, "plain")
	for kind := range plain {
		if zipped[kind]*10 < plain[kind]*9 {
			t.Errorf("%s: compressed %d bytes without the feature, plain %d", kind, zipped[kind], plain[kind])
		}
	}
}

// TestStateSyncCompression: a sync exchange compresses the batches of the
// shared collections declared compressed, and only those.
func TestStateSyncCompression(t *testing.T) {
	// exchange syncs two owners and returns what one of them wrote.
	exchange := func(declared bool) int64 {
		w := newWorld(t)
		cols := func() []Collection {
			return []Collection{
				{Name: "notes", Mode: Shared, Compress: declared, Shared: SharedLimits{MaxEntries: 1 << 12, MaxBytes: 1 << 22}},
				{Name: "keys", Mode: Shared, Shared: SharedLimits{MaxEntries: 1 << 12, MaxBytes: 1 << 22}},
			}
		}
		a := openState(t, Options{Collections: cols()})
		b := openState(t, Options{Collections: cols()})
		ad, written := w.startCounted(w.owner("A"), a, keywire.Config{Compression: keywire.CompressForce})
		bd := w.start(w.owner("B"), b, keywire.Config{Compression: keywire.CompressForce})
		for i := range compressRows {
			if err := a.Update(testCtx(t), func(tx Tx) error {
				if err := tx.Put("notes", fmt.Sprint(i), jsonRow(i)); err != nil {
					return err
				}
				return tx.Put("keys", fmt.Sprint(i), jsonRow(i))
			}); err != nil {
				t.Fatal(err)
			}
		}
		return sent(t, written, func() {
			connect(t, bd, ad)
			waitFor(t, func() bool {
				p1, err := b.Read(context.Background(), "keys", 0, compressRows, 1<<22)
				p2, err2 := b.Read(context.Background(), "notes", 0, compressRows, 1<<22)
				return err == nil && err2 == nil && len(p1.Rows) == compressRows && len(p2.Rows) == compressRows
			})
		})
	}
	declared, none := exchange(true), exchange(false)
	t.Logf("sync of two collections: %d bytes with one declared compressed, %d with none", declared, none)
	// keys, never compressed, is about half of it either way.
	if declared*10 < none*4 {
		t.Errorf("%d bytes of %d: the undeclared collection was compressed", declared, none)
	}
	if declared*10 > none*7 {
		t.Errorf("%d bytes of %d: the declared collection was not compressed", declared, none)
	}
}

// BenchmarkMirrors: a client following 20 collections declared
// compressed, each changing in turn: the Node's bytes on the wire and the
// memory its side holds, at a given bound of compressing streams per
// connection.
func BenchmarkMirrors(b *testing.B) {
	const mirrors, rounds = 20, 50
	for _, bound := range []int{0, 4 * compress.EncoderBytes, 1 << 20, 2 << 20, 4 << 20} {
		name := fmt.Sprintf("budget %d KiB", bound/1024)
		if bound == 0 {
			name = "none declared"
		}
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				w := newWorld(b)
				var cols []Collection
				for i := range mirrors {
					cols = append(cols, Collection{Name: fmt.Sprint("c", i), Mode: Owned, Access: Members, Compress: bound > 0})
				}
				node := openState(b, Options{Collections: cols})
				l := keywire.DefaultLimits()
				l.CompressionMemory = max(bound, 1)
				force := keywire.Config{Compression: keywire.CompressForce}
				nd, written := w.startCounted(w.owner("Node"), node, keywire.Config{Limits: l, Compression: keywire.CompressForce})
				p := &pair{w: w, node: nd, member: w.start(w.member("Phone"), openState(b, Options{}), force)}
				connect(b, p.member, p.node)
				cl := client(b, p.member, p.node)
				var subs []*Subscription
				for i := range mirrors {
					sub, err := cl.Subscribe(testCtx(b), fmt.Sprint("c", i), nil)
					if err != nil {
						b.Fatal(err)
					}
					subs = append(subs, sub)
					if _, err := sub.Next(testCtx(b)); err != nil {
						b.Fatal(err)
					}
				}
				start := written.Load()
				raw := 0
				for r := range rounds {
					for i, sub := range subs {
						row := jsonRow(r*mirrors + i)
						raw += len(row)
						if err := node.Update(testCtx(b), func(tx Tx) error { return tx.Put(fmt.Sprint("c", i), fmt.Sprint(r), row) }); err != nil {
							b.Fatal(err)
						}
						if _, err := sub.Next(testCtx(b)); err != nil {
							b.Fatal(err)
						}
					}
				}
				wire := written.Load() - start
				runtime.GC()
				var after runtime.MemStats
				runtime.ReadMemStats(&after)
				b.ReportMetric(float64(wire)/float64(rounds*mirrors), "wireB/row")
				b.ReportMetric(float64(raw)/float64(rounds*mirrors), "rawB/row")
				// Both ends run in this process: the client's decoders
				// count too.
				b.ReportMetric(float64(after.HeapInuse)/1024, "heapKiB")
				for _, s := range subs {
					_ = s.Close()
				}
			}
		})
	}
}
