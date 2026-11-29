package keywire

import (
	"io"
	"runtime"
	"testing"
	"time"
)

func benchConn(b *testing.B) (*Stream, *Stream) {
	b.Helper()
	server := newDevice(b, testNetwork)
	client := newDevice(b, testNetwork)
	admitKey(b, server.net.cfg.Roster, client.kp.Public)
	c, err := client.net.dial(b.Context(), server.url, server.kp.Public)
	if err != nil {
		b.Fatal(err)
	}
	st, err := c.OpenStream(b.Context())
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
	return st, peer
}

func BenchmarkBulk(b *testing.B) {
	st, peer := benchConn(b)
	go func() { _, _ = io.Copy(io.Discard, peer) }()
	buf := make([]byte, 256<<10)
	b.SetBytes(int64(len(buf)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := st.Write(buf); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSmallWrites(b *testing.B) {
	st, peer := benchConn(b)
	go func() { _, _ = io.Copy(io.Discard, peer) }()
	buf := make([]byte, 100)
	b.SetBytes(int64(len(buf)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := st.Write(buf); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStreamOpen(b *testing.B) {
	server := newDevice(b, testNetwork)
	client := newDevice(b, testNetwork)
	admitKey(b, server.net.cfg.Roster, client.kp.Public)
	c, err := client.net.dial(b.Context(), server.url, server.kp.Public)
	if err != nil {
		b.Fatal(err)
	}
	go func() {
		buf := make([]byte, 1)
		for {
			st, err := server.net.AcceptStream(b.Context())
			if err != nil {
				return
			}
			if _, err := io.ReadFull(st, buf); err != nil {
				return
			}
			if _, err := st.Write(buf); err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, st)
			_ = st.CloseWrite()
		}
	}()
	buf := []byte{1}
	b.ReportAllocs()
	for b.Loop() {
		st, err := c.OpenStream(b.Context())
		if err != nil {
			b.Fatal(err)
		}
		if _, err := st.Write(buf); err != nil {
			b.Fatal(err)
		}
		if err := st.CloseWrite(); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(st, buf); err != nil {
			b.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, st); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkRelayedBulk measures one stream from a device to a Node through
// a relay, all over WebSocket on loopback.
func BenchmarkRelayedBulk(b *testing.B) {
	p := newRelayPairNode(b, RelayConfig{})
	d := newDevice(b, testNetwork)
	admitKey(b, p.net.cfg.Roster, d.kp.Public)
	if _, err := d.net.cfg.Roster.Apply(p.net.cfg.Roster.Records()); err != nil {
		b.Fatal(err)
	}
	via, err := d.net.dialRelay(b.Context(), p.url)
	if err != nil {
		b.Fatal(err)
	}
	c, err := d.net.dialVia(b.Context(), via, p.kp.Public)
	if err != nil {
		b.Fatal(err)
	}
	st, err := c.OpenStream(b.Context())
	if err != nil {
		b.Fatal(err)
	}
	if _, err := st.Write([]byte{0}); err != nil {
		b.Fatal(err)
	}
	peer, err := p.net.AcceptStream(b.Context())
	if err != nil {
		b.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, peer) }()
	buf := make([]byte, 256<<10)
	b.SetBytes(int64(len(buf)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := st.Write(buf); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkDial measures a connection from dial to accept: WebSocket, the
// IK handshake and the roster check, on loopback.
func BenchmarkDial(b *testing.B) {
	server := newDevice(b, testNetwork)
	client := newDevice(b, testNetwork)
	admitKey(b, server.net.cfg.Roster, client.kp.Public)
	b.ReportAllocs()
	for b.Loop() {
		c, err := client.net.dial(b.Context(), server.url, server.kp.Public)
		if err != nil {
			b.Fatal(err)
		}
		sc, err := server.net.acceptConn(b.Context())
		if err != nil {
			b.Fatal(err)
		}
		_ = c.Close()
		_ = sc.Close()
	}
}

// BenchmarkIdleConns reports the memory and goroutines an idle connection
// takes, both ends together: what a relay or Node pays per peer.
func BenchmarkIdleConns(b *testing.B) {
	server := newDevice(b, testNetwork)
	client := newDevice(b, testNetwork)
	admitKey(b, server.net.cfg.Roster, client.kp.Public)
	inUse := func() (uint64, int) {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapInuse + m.StackInuse, runtime.NumGoroutine()
	}
	for b.Loop() {
		time.Sleep(100 * time.Millisecond)
		before, goroutines := inUse()
		const n = 200
		conns := make([]*Conn, 0, 2*n)
		for range n {
			c, err := client.net.dial(b.Context(), server.url, server.kp.Public)
			if err != nil {
				b.Fatal(err)
			}
			sc, err := server.net.acceptConn(b.Context())
			if err != nil {
				b.Fatal(err)
			}
			conns = append(conns, c, sc)
		}
		time.Sleep(500 * time.Millisecond)
		after, more := inUse()
		b.ReportMetric(float64(after-before)/n/1024, "KiB/conn")
		b.ReportMetric(float64(more-goroutines)/n, "goroutines/conn")
		for _, c := range conns {
			_ = c.Close()
		}
	}
}
