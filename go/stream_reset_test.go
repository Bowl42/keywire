package keywire

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/observe"
)

// gatedConn is a net.Conn whose reads wait while it is held: a path that
// stops delivering for a moment, as a congested or lossy one does, without
// dying.
type gatedConn struct {
	net.Conn
	mu   sync.Mutex
	open chan struct{} // closed while reads flow
}

func newGatedConn(c net.Conn) *gatedConn {
	g := &gatedConn{Conn: c, open: make(chan struct{})}
	close(g.open)
	return g
}

func (g *gatedConn) hold() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.open = make(chan struct{})
}

func (g *gatedConn) release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	close(g.open)
}

func (g *gatedConn) Read(p []byte) (int, error) {
	g.mu.Lock()
	open := g.open
	g.mu.Unlock()
	<-open
	return g.Conn.Read(p)
}

// pathGate holds both ends of a path: neither hears the other.
type pathGate []*gatedConn

func (g pathGate) hold() {
	for _, c := range g {
		c.hold()
	}
}

func (g pathGate) release() {
	for _, c := range g {
		c.release()
	}
}

// relayTestConnectGated is relayTestConnect with the device's relay
// session behind a gate at both ends.
func relayTestConnectGated(t *testing.T, r *Relay, n *Network) (*Conn, pathGate) {
	t.Helper()
	a, b := net.Pipe()
	ga, gb := newGatedConn(a), newGatedConn(b)
	gate := pathGate{ga, gb}
	local, remote := newFramedStream(ga), newFramedStream(gb)
	t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
	result := make(chan *relaySession, 1)
	go func() {
		hs, id, peer, err := handshakeAsDialed(testCtx(t), r, remote)
		if err != nil {
			_ = remote.Close()
			result <- nil
			return
		}
		result <- r.attach(remote, hs, id, peer)
	}()
	hs, err := dialRelayHandshake(testCtx(t), local, n.cfg)
	if err != nil {
		t.Fatal(err)
	}
	session := <-result
	if session == nil {
		t.Fatal("relay refused session")
	}
	c := newConn(local, hs, Peer{}, true, n.cfg.Limits, nil)
	c.relay = true
	c.via = "ws://relay.example/"
	n.registerRelayIncoming(c)
	n.relays.mu.Lock()
	n.relays.entries[c.via] = &relayEntry{conn: c, refs: 1, idle: time.Now()}
	n.relays.mu.Unlock()
	t.Cleanup(func() { _ = c.Close(); r.remove(session) })
	return c, gate
}

// TestLiveRelayedStreamSurvivesSlowPath streams data from a Node to a
// device through a relay, as a long answer is, while the Node's relay path
// stops delivering for 4 s, longer than a liveness probe waits but far
// short of the idle timeout. Whatever probes it then, a new connection to
// the peer or a network change, the stream must carry on: the path was
// slow, not dead, and another path works. Before, the Node failed the
// relayed connection on the missed probe, the relay reset the other leg,
// and the device's stream ended with "stream reset by remote side
// (code 0)".
func TestLiveRelayedStreamSurvivesSlowPath(t *testing.T) {
	for _, trigger := range []string{"new_connection", "network_changed"} {
		t.Run(trigger, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newForwardFixture(t, nil)
				r := relayTestServer(t, RelayConfig{})
				_, gate := relayTestConnectGated(t, r, f.b.net)
				via, _ := relayTestConnect(t, r, f.client.net)
				c, err := f.client.net.dialVia(testCtx(t), via, f.b.kp.Public)
				if err != nil {
					t.Fatal(err)
				}
				peer, err := acceptFrom(testCtx(t), f.b.net, f.client.kp.Public)
				if err != nil {
					t.Fatal(err)
				}
				st, err := c.OpenStream(testCtx(t))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := st.Write([]byte{1}); err != nil {
					t.Fatal(err)
				}
				answer, err := peer.acceptStream(testCtx(t))
				if err != nil {
					t.Fatal(err)
				}
				// The Node streams its answer, a chunk every 100 ms.
				ctx, stop := context.WithCancel(t.Context())
				defer stop()
				written := make(chan error, 1)
				go func() {
					chunk := make([]byte, 64)
					for ctx.Err() == nil {
						if _, err := answer.Write(chunk); err != nil {
							written <- err
							return
						}
						time.Sleep(100 * time.Millisecond)
					}
					written <- answer.CloseWrite()
				}()
				read := make(chan error, 1)
				go func() {
					_, err := io.Copy(io.Discard, st)
					read <- err
				}()
				time.Sleep(time.Second)
				synctest.Wait()

				gate.hold()
				switch trigger {
				case "new_connection":
					connectForwardTest(t, f.client, f.b)
				case "network_changed":
					// The Node's network watcher fires, as on a route
					// change or its periodic poll.
					f.b.net.NetworkChanged()
				}
				time.Sleep(4 * time.Second)
				gate.release()
				time.Sleep(2 * time.Second)
				synctest.Wait()

				if c.Err() != nil || peer.Err() != nil {
					stop()
					t.Fatalf("a stream ended while its path was only slow: the device read %v, the Node wrote %v", <-read, <-written)
				}
				stop()
				if err := <-written; err != nil {
					t.Fatal(err)
				}
				if err := <-read; err != nil {
					t.Fatalf("stream did not end cleanly: %v", err)
				}
				if errors.Is(c.Err(), mux.ErrTimeout) || errors.Is(peer.Err(), mux.ErrTimeout) {
					t.Fatal("a probe failed a connection that carried a stream")
				}
			})
		})
	}
}

// TestRelayedPathResetIsNamed has the Node register at the relay again,
// which ends its old registration and so the connection through it. The
// device's stream must say its connection's path was reset, not that the
// Node reset the stream, and the content-free log must say why the
// connection and the stream ended.
func TestRelayedPathResetIsNamed(t *testing.T) {
	r, f, via, _ := relayFixture(t, RelayConfig{Sessions: 2, SessionsPerNetwork: 2})
	var logged syncBuffer
	f.client.net.cfg.Observer = observe.Log(slog.New(slog.NewTextHandler(&logged, nil)))
	c, err := f.client.net.dialVia(testCtx(t), via, f.b.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acceptFrom(testCtx(t), f.b.net, f.client.kp.Public); err != nil {
		t.Fatal(err)
	}
	st, err := c.OpenStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	relayTestConnect(t, r, f.b.net)
	_, err = st.Read(make([]byte, 1))
	var reset *ResetError
	if !errors.As(err, &reset) || !reset.Remote || !strings.Contains(err.Error(), "path was reset") {
		t.Fatalf("stream ended with %v", err)
	}
	<-c.Done()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logged.String(), "reason=path_reset") || !strings.Contains(logged.String(), "how=conn_ended") {
		if time.Now().After(deadline) {
			t.Fatalf("log does not say why:\n%s", logged.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
