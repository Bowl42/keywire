package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/state"
)

// app is the application identifier of the benchmark's Network.
const app = "livebench"

// connectTimeout bounds each client's connection and its first batches.
const connectTimeout = 10 * time.Second

// fanout is the Node serving the State over loopback WebSocket, and the
// clients following its live collections: each a member device of the
// Network with a keywire Network of its own, subscribed to every run's
// live collection through a state Client.
type fanout struct {
	c       config
	network keywire.NetworkID
	nodeKey keywire.Key
	records [][]byte
	node    *keywire.Network
	server  *http.Server
	url     string
	clients []*client
	s       *stats
	f       *failer
	ctx     context.Context
	closed  bool
	// secret is the loopback secret file the node and its clients share,
	// in a directory of the bench's own, removed as it closes.
	secret string
}

// client is one member device. Each connection is a new keywire Network
// (and an empty State, whose extension a Client needs) under the same
// key, so a reconnect is a new handshake; the subscriptions resume from
// the cursors the last ones reached.
type client struct {
	fan     *fanout
	i       int
	key     keywire.Keypair
	cursors []*state.Cursor // per run
	net     *keywire.Network
	st      *state.State
	subs    []*state.Subscription
	ectx    context.Context // this connection's: drop ends it
	stop    context.CancelFunc
	readers sync.WaitGroup
}

func startFanout(ctx context.Context, c config, st *state.State, s *stats, f *failer) (*fanout, error) {
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	signer := keywire.NewSigner(seed)
	network := keywire.GenesisNetwork(signer.Public())
	roster, err := keywire.OpenRoster(network, keywire.MemoryRosterStore(), time.Now)
	if err != nil {
		return nil, err
	}
	nodeKey, err := keywire.GenerateKeypair()
	if err != nil {
		return nil, err
	}
	if err := roster.Grant(signer, keywire.Grant{Kind: keywire.GrantOwnerAdd, Signing: signer.Public(), Noise: nodeKey.Public, Name: "Node"}); err != nil {
		return nil, err
	}
	fan := &fanout{c: c, network: network, nodeKey: nodeKey.Public, s: s, f: f, ctx: ctx}
	for i := range c.Clients {
		kp, err := keywire.GenerateKeypair()
		if err != nil {
			return nil, err
		}
		if err := roster.Grant(signer, keywire.Grant{Kind: keywire.GrantMember, Noise: kp.Public, Name: fmt.Sprintf("Client %d", i), Expires: time.Now().Add(48 * time.Hour)}); err != nil {
			return nil, err
		}
		fan.clients = append(fan.clients, &client{fan: fan, i: i, key: kp, cursors: make([]*state.Cursor, c.Runs)})
	}
	fan.records = roster.Records()
	dir, err := os.MkdirTemp("", "livebench-secret")
	if err != nil {
		return nil, err
	}
	fan.secret = filepath.Join(dir, "loopback-secret")
	// Each client holds one stream per run on its connection.
	limits := keywire.DefaultLimits()
	limits.ExtensionStreams = max(limits.ExtensionStreams, c.Runs+8)
	fan.node, err = keywire.New(keywire.Config{
		App: app, Network: network, Keypair: nodeKey, Roster: roster, Signer: signer,
		Extensions: []keywire.Extension{st.Extension()}, Limits: limits,
		LoopbackSecretFile: fan.secret,
	})
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = fan.node.Close()
		return nil, err
	}
	fan.url = "ws://" + ln.Addr().String()
	fan.server = &http.Server{Handler: fan.node, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = fan.server.Serve(ln) }()
	for _, cl := range fan.clients {
		if err := cl.connect(ctx); err != nil {
			fan.close()
			return nil, fmt.Errorf("client %d: %w", cl.i, err)
		}
	}
	return fan, nil
}

// begin starts each client's readers and its reconnect schedule.
func (fan *fanout) begin(base time.Time, wg *sync.WaitGroup) {
	for _, cl := range fan.clients {
		wg.Go(func() { cl.loop(base) })
	}
}

// close drops every client and stops the Node; it may be called again.
func (fan *fanout) close() {
	if fan.closed {
		return
	}
	fan.closed = true
	for _, cl := range fan.clients {
		cl.drop()
	}
	_ = fan.server.Close()
	_ = fan.node.Close()
	if fan.secret != "" {
		_ = os.RemoveAll(filepath.Dir(fan.secret))
	}
}

// connect opens a new connection and subscribes to every run's live
// collection, from the cursors held, through to each one's first batch.
func (cl *client) connect(ctx context.Context) error {
	fan := cl.fan
	roster, err := keywire.OpenRoster(fan.network, keywire.MemoryRosterStore(), time.Now)
	if err != nil {
		return err
	}
	if _, err := roster.Apply(fan.records); err != nil {
		return err
	}
	store, err := state.NewMemStore(state.MemLimits{})
	if err != nil {
		return err
	}
	cl.st, err = state.Open(ctx, state.Options{Store: store})
	if err != nil {
		return err
	}
	cl.net, err = keywire.New(keywire.Config{App: app, Network: fan.network, Keypair: cl.key, Roster: roster,
		Extensions: []keywire.Extension{cl.st.Extension()}, LoopbackSecretFile: fan.secret})
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	if err := cl.net.Connect(cctx, fan.url, fan.nodeKey); err != nil {
		return err
	}
	sc, err := state.NewClient(state.ForPeer(cl.net, fan.nodeKey), state.ClientOptions{})
	if err != nil {
		return err
	}
	cl.ectx, cl.stop = context.WithCancel(ctx)
	cl.subs = cl.subs[:0]
	for r := range fan.c.Runs {
		sub, err := sc.Subscribe(cl.ectx, liveColl(r), cl.cursors[r])
		if err != nil {
			return err
		}
		cl.subs = append(cl.subs, sub)
		// The first batch tells the client where it is; its rows are
		// counted, but not as delivery lag, which a reconnect would
		// distort.
		b, err := sub.Next(cctx)
		if err != nil {
			return err
		}
		fan.s.clientBytes.Add(rowBytes(b))
		cursor := b.Cursor
		cl.cursors[r] = &cursor
		fan.s.prog.reached(fan.s.prog.clientIndex(cl.i, r), cursor.Seq)
	}
	return nil
}

func rowBytes(b state.Batch) int64 {
	n := 0
	for _, r := range b.Rows {
		n += len(r.Data)
	}
	return int64(n)
}

// drop ends the client's subscriptions and closes its connection.
func (cl *client) drop() {
	if cl.stop != nil {
		cl.stop()
	}
	cl.readers.Wait()
	for _, sub := range cl.subs {
		_ = sub.Close()
	}
	cl.subs = cl.subs[:0]
	if cl.net != nil {
		_ = cl.net.Close()
		cl.net = nil
	}
	if cl.st != nil {
		_ = cl.st.Close()
		cl.st = nil
	}
}

// loop reads the current subscriptions and, if reconnects are set,
// drops the connection every Reconnect (the clients staggered across
// it) and connects again, resuming from the cursors reached.
func (cl *client) loop(base time.Time) {
	fan := cl.fan
	ctx := fan.ctx
	every := fan.c.Reconnect
	next := time.Now().Add(every * time.Duration(cl.i+1) / time.Duration(len(fan.clients)))
	for {
		cl.read(base)
		if every == 0 || !cl.waitReconnect(next) {
			// No more reconnects once the load is over: the clients
			// take the last versions on the connections they hold.
			if fan.c.failAtEnd {
				select {
				case <-fan.s.loadDone:
					fan.f.fail(fmt.Errorf("client %d: failed at the load's end", cl.i))
				case <-ctx.Done():
				}
			}
			<-ctx.Done()
			return
		}
		next = next.Add(every)
		cl.drop()
		t0 := time.Now()
		if err := cl.connect(ctx); err != nil {
			if ctx.Err() == nil {
				fan.f.fail(fmt.Errorf("client %d reconnecting: %w", cl.i, err))
			}
			return
		}
		fan.s.reconnects.add(time.Since(t0))
	}
}

// waitReconnect waits for the next reconnect, reporting false if the load
// or the scenario ends first.
func (cl *client) waitReconnect(at time.Time) bool {
	timer := time.NewTimer(time.Until(at))
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-cl.fan.s.loadDone:
		return false
	case <-cl.fan.ctx.Done():
		return false
	}
}

// read starts a reader for each subscription, until drop.
func (cl *client) read(base time.Time) {
	ctx := cl.ectx
	for r, sub := range cl.subs {
		cl.readers.Go(func() {
			for {
				b, err := sub.Next(ctx)
				if err != nil {
					// Ended by drop or the scenario's end; anything
					// else is a failure.
					if ctx.Err() == nil {
						cl.fan.f.fail(fmt.Errorf("client %d, run %d: %w", cl.i, r, err))
					}
					return
				}
				if !cl.fan.s.pause(ctx) {
					return
				}
				n, lag, ok := delivered(b, base)
				cl.fan.s.clientBytes.Add(n)
				if ok {
					cl.fan.s.clientDelivery.add(lag)
				}
				cursor := b.Cursor
				cl.cursors[r] = &cursor
				cl.fan.s.prog.reached(cl.fan.s.prog.clientIndex(cl.i, r), cursor.Seq)
			}
		})
	}
}
