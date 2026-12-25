package state

import (
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

// cutProxy forwards TCP connections to target until held, when it passes
// nothing on, and cut, when it closes them all.
type cutProxy struct {
	addr  string
	held  atomic.Bool
	mu    sync.Mutex
	conns []net.Conn
}

func newCutProxy(t *testing.T, target string) *cutProxy {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &cutProxy{addr: l.Addr().String()}
	t.Cleanup(func() { _ = l.Close(); p.cut() })
	pipe := func(dst, src net.Conn) {
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			if err != nil {
				return
			}
			for p.held.Load() {
				time.Sleep(time.Millisecond)
			}
			if _, err := dst.Write(buf[:n]); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", target)
			if err != nil {
				_ = c.Close()
				continue
			}
			p.mu.Lock()
			p.conns = append(p.conns, c, up)
			p.mu.Unlock()
			go pipe(up, c)
			go pipe(c, up)
		}
	}()
	return p
}

func (p *cutProxy) cut() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
}

// Sync runs on the connection to a peer that new streams take; when that
// one dies with a change on its way, the connection that takes them next
// carries the change, though nothing changed since.
func TestSharedSyncCatchesUpOnTheNextPrimary(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	ak, bk, mk := w.owner("A"), w.owner("B"), w.member("Phone")
	as, ms := sharedState(t), sharedState(t)
	// B only forwards: no State of its own relays the change.
	// All passive: no connection made after the cut syncs on its own.
	passive := keywire.Config{Passive: true}
	a, b, m := w.start(ak, as, passive), w.startExts(bk, nil, passive), w.start(mk, ms, passive)
	connect(t, m, b)
	connect(t, a, b)
	// A uses the member, reached through B: that forwarded connection is
	// kept beside the direct one the member makes next, as an alternate.
	st, err := a.net.OpenStream(t.Context(), mk.Public)
	if err != nil {
		t.Fatal(err)
	}
	st.Reset(0)
	proxy := newCutProxy(t, strings.TrimPrefix(a.url, "ws://"))
	if err := m.net.Connect(t.Context(), "ws://"+proxy.addr, ak.Public); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return a.net.Path(mk.Public).Kind == "direct" })
	put(t, as, "kv", "warm", "up")
	waitValue(t, ms, "kv", "warm", "up")
	// The change goes to the direct connection, which dies with it.
	proxy.held.Store(true)
	put(t, as, "kv", "theme", "dark")
	time.Sleep(100 * time.Millisecond)
	proxy.cut()
	waitFor(t, func() bool { return a.net.Path(mk.Public).Kind == "forwarded" })
	waitValue(t, ms, "kv", "theme", "dark")
}
