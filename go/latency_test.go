package keywire

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
)

type latencyRecord struct {
	data    []byte
	arrives time.Time
}

// latencyRecords models delay and a blackholed path using bounded records.
type latencyRecords struct {
	in, out chan latencyRecord
	closed  chan struct{}
	once    *sync.Once
	delay   time.Duration
	// delays, if set, gives each record's delay instead.
	delays func() time.Duration
	drop   atomic.Bool
}

func (r *latencyRecords) ReadRecord(ctx context.Context) ([]byte, error) {
	select {
	case packet := <-r.in:
		if delay := time.Until(packet.arrives); delay > 0 {
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-r.closed:
				return nil, io.EOF
			}
		}
		return packet.data, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-r.closed:
		return nil, io.EOF
	}
}

func (r *latencyRecords) WriteRecord(ctx context.Context, b []byte) error {
	if r.drop.Load() {
		return nil
	}
	delay := r.delay
	if r.delays != nil {
		delay = r.delays()
	}
	select {
	case r.out <- latencyRecord{data: append([]byte(nil), b...), arrives: time.Now().Add(delay)}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-r.closed:
		return io.ErrClosedPipe
	}
}

func (r *latencyRecords) Close() error {
	r.once.Do(func() { close(r.closed) })
	return nil
}

func latencyConn(t *testing.T, n *Network, peer Peer, delay time.Duration, via string) (*Conn, *latencyRecords) {
	t.Helper()
	return latencyConnWith(t, n, peer, func() time.Duration { return delay }, via)
}

// latencyConnWith is latencyConn with each record from the peer delayed
// by delays, called by one writer at a time.
func latencyConnWith(t *testing.T, n *Network, peer Peer, delays func() time.Duration, via string) (*Conn, *latencyRecords) {
	t.Helper()
	a, b := make(chan latencyRecord, 16), make(chan latencyRecord, 16)
	closed, once := make(chan struct{}), &sync.Once{}
	local := &latencyRecords{in: a, out: b, closed: closed, once: once}
	remote := &latencyRecords{in: b, out: a, closed: closed, once: once, delays: delays}
	cfg := mux.Config{MaxStreams: 256, AcceptBacklog: 32, KeepAlive: keepAliveFor(peer, 15*time.Second), Timeout: 45 * time.Second, StallTimeout: 30 * time.Second, ServiceTimeout: serviceTimeout}
	c := &Conn{tracked: make(chan struct{}), peer: peer, via: via, sync: newRosterSync(n.cfg.Roster), dialer: true}
	cfg.Services[1] = c.sync.serve
	cfg.Dialer = true
	c.sess = mux.New(local, cfg)
	cfg.Dialer = false
	cfg.Services[1] = newRosterSync(n.cfg.Roster).serve
	other := mux.New(remote, cfg)
	t.Cleanup(func() { c.sess.Close(); other.Close() })
	return c, remote
}

func settleLatency(delay time.Duration) {
	synctest.Wait()
	time.Sleep(4*delay + time.Millisecond)
	synctest.Wait()
}
