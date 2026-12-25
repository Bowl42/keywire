package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/observe"
	"github.com/openvandra/keywire/go/state"
)

// sharedCollection is the shared collection every interop device
// replicates: admitted devices, values up to 256 KiB. TypeScript tests
// declare the same.
var sharedCollection = state.Collection{
	Name: "shared", Mode: state.Shared, Participants: state.Admitted,
	Shared: state.SharedLimits{MaxValue: 256 << 10, MaxBytes: 4 << 20},
}

// peerFeeds are the interop feeds, feed-…: each keeps its last 5
// entries, and withholds from every reader an entry starting "hidden:",
// as the TypeScript tests expect.
var peerFeeds = state.Feed{
	Name: "feed-", Prefix: true, Access: state.Members, MaxEntries: 5,
	Filter: func(_ keywire.Peer, _ string, e state.FeedEntry) bool {
		return !bytes.HasPrefix(e.Data, []byte("hidden:"))
	},
}

// newState opens a Node's State for interop: owned collections in memory
// (those named coll-…, multi-… and counters), logs, blobs, a query and a channel, and a few commands that
// change them (as the TypeScript tests expect).
func newState(tracing bool) *state.State {
	var observer observe.Observer
	var traces *stateTraceObserver
	if tracing {
		traces = new(stateTraceObserver)
		observer = traces
	}
	store, err := state.NewMemStore(state.MemLimits{})
	if err != nil {
		log.Fatal(err)
	}
	st, err := state.Open(context.Background(), state.Options{
		Store: store, Observer: observer,
		Collections: []state.Collection{
			{Name: "coll-", Prefix: true, Mode: state.Owned, Access: state.Members},
			{Name: "multi-", Prefix: true, Mode: state.Owned, Access: state.Members},
			{Name: "counters", Mode: state.Owned, Access: state.Members},
			sharedCollection,
		},
		Feeds:    []state.Feed{peerFeeds},
		Limits:   state.Limits{ChunkSize: blobChunk, MaxBlob: maxPeerBlob, MaxQueryArgs: 512 << 10},
		Debounce: 10 * time.Millisecond,
		// A feed subscriber TypeScript tests stall is cut off soon.
		FeedStall: 2 * time.Second,
	})
	if err != nil {
		log.Fatal(err)
	}
	logs, err := state.NewMemLogs(state.MemLogsLimits{Logs: 4096, Entries: 1 << 16, Bytes: 64 << 20}, st.LogChanged)
	if err != nil {
		log.Fatal(err)
	}
	k := &kept{blobs: map[string]*memBlob{}, partial: map[upload]*partial{}, cut: map[upload]bool{}}
	p := &pattern{cut: map[string]bool{}}
	must(st.HandleLogs("", logs, state.Members))
	must(st.HandleBlobs("blob/", p, state.Members))
	must(st.HandleBlobs("corrupt/", p, state.Members))
	must(st.HandleBlobs("cut/", p, state.Members))
	must(st.HandleBlobs("kept/", k, state.Members))
	must(st.HandleBlobWrites("kept/", k, state.Members))
	must(st.HandleBlobWrites("cut/", k, state.Members))
	must(st.HandleQuery("upper", upper{}, state.Members))
	must(st.HandleQuery("shared-get", sharedGet{st}, state.Members))
	must(st.HandleChannel("echo", echoChannel, state.Members))
	if traces != nil {
		must(st.HandleQuery("trace-syncs", queryFunc(func(_ context.Context, _ keywire.Peer, args []byte) ([]byte, error) {
			return strconv.AppendUint(nil, traces.completed(string(args)), 10), nil
		}), state.Members))
	}
	register(st, logs)
	admitted(st)
	return st
}

// admittedCap is the cap of the routes named "admitted".
const admittedCap = 16

// admissions counts what the "admitted" routes admitted and released,
// and the declared bytes they hold.
type admissions struct {
	mu                       sync.Mutex
	admitted, released, held int
}

// admit refuses a declared length of 13, and admits any other within the
// cap, holding it until released.
func (a *admissions) admit(_ context.Context, _ keywire.Peer, _ string, n int) (func(), error) {
	if n == 13 {
		return nil, &state.Rejection{Code: "over_quota", Message: "declared 13"}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.admitted++
	a.held += n
	return func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.released++
		a.held -= n
	}, nil
}

// admitted registers a query, a channel and a command named "admitted",
// each capped at admittedCap bytes and admitted by one Admit, and the
// query "admissions", which tells that Admit's counts as "admitted
// released held".
func admitted(st *state.State) {
	a := &admissions{}
	opts := []state.HandleOption{state.WithMaxPayload(admittedCap), state.WithAdmit(a.admit)}
	must(st.HandleQuery("admitted", queryFunc(func(_ context.Context, _ keywire.Peer, args []byte) ([]byte, error) {
		return args, nil
	}), state.Members, opts...))
	must(st.HandleChannel("admitted", func(ctx context.Context, _ keywire.Peer, payload []byte, ch state.Channel) error {
		return ch.Send(ctx, payload)
	}, state.Members, opts...))
	must(st.Handle("admitted", func(context.Context, state.Call) error { return nil }, state.Members, opts...))
	must(st.HandleQuery("admissions", queryFunc(func(context.Context, keywire.Peer, []byte) ([]byte, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		return fmt.Appendf(nil, "%d %d %d", a.admitted, a.released, a.held), nil
	}), state.Members))
}

// queryFunc is a function as a QuerySource.
type queryFunc func(ctx context.Context, peer keywire.Peer, args []byte) ([]byte, error)

func (f queryFunc) Query(ctx context.Context, peer keywire.Peer, args []byte) ([]byte, error) {
	return f(ctx, peer, args)
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// fields splits a payload into n fields separated by NUL bytes.
func fields(p []byte, n int) ([][]byte, error) {
	f := bytes.SplitN(p, []byte{0}, n)
	if len(f) != n {
		return nil, &state.Rejection{Code: "bad_payload", Message: "want " + strconv.Itoa(n) + " fields"}
	}
	return f, nil
}

func register(st *state.State, logs *state.MemLogs) {
	// put: collection, id, data
	must(st.Handle("put", func(_ context.Context, c state.Call) error {
		f, err := fields(c.Payload, 3)
		if err != nil {
			return err
		}
		return c.Tx.Put(string(f[0]), string(f[1]), f[2])
	}, state.Members))
	// delete: collection, id
	must(st.Handle("delete", func(_ context.Context, c state.Call) error {
		f, err := fields(c.Payload, 2)
		if err != nil {
			return err
		}
		return c.Tx.Delete(string(f[0]), string(f[1]))
	}, state.Members))
	// append: log, entries...; appending is idempotent by the command key
	// only through the outcome, which is what the tests check.
	must(st.Handle("append", func(_ context.Context, c state.Call) error {
		f := bytes.Split(c.Payload, []byte{0})
		return logs.Append(string(f[0]), f[1:]...)
	}, state.Members))
	// slow-incr: counter id; increments the row counters/id after a delay
	// long enough for a test to drop the connection while it runs. The
	// count is a row, so a run whose outcome was not recorded changed
	// nothing, and the client's resend must be deduplicated.
	must(st.Handle("slow-incr", func(ctx context.Context, c state.Call) error {
		select {
		case <-time.After(300 * time.Millisecond):
		case <-ctx.Done():
			return ctx.Err()
		}
		id := string(c.Payload)
		n := 0
		if v, ok, err := c.Tx.Get("counters", id); err != nil {
			return err
		} else if ok {
			n, _ = strconv.Atoi(string(v))
		}
		return c.Tx.Put("counters", id, []byte(strconv.Itoa(n+1)))
	}, state.Members))
	// feed-append: feed, entries...; appended with a row counting them, in
	// the command's transaction. feed-drop: feed.
	must(st.Handle("feed-append", func(_ context.Context, c state.Call) error {
		f := bytes.Split(c.Payload, []byte{0})
		for _, e := range f[1:] {
			if _, err := c.Tx.Append(string(f[0]), e); err != nil {
				return err
			}
		}
		return c.Tx.Put("counters", "feed:"+string(f[0]), []byte(strconv.Itoa(len(f)-1)))
	}, state.Members))
	must(st.Handle("feed-drop", func(_ context.Context, c state.Call) error {
		return c.Tx.DropFeed(string(c.Payload))
	}, state.Members))
	// mint: counter id; counts its runs in counters/id and answers the
	// result "minted <id> <runs>", so a resend getting the same result
	// shows the handler did not run again.
	must(st.Handle("mint", func(_ context.Context, c state.Call) error {
		id := string(c.Payload)
		n := 0
		if v, ok, err := c.Tx.Get("counters", id); err != nil {
			return err
		} else if ok {
			n, _ = strconv.Atoi(string(v))
		}
		if err := c.Tx.Put("counters", id, []byte(strconv.Itoa(n+1))); err != nil {
			return err
		}
		return c.SetResult(fmt.Appendf(nil, "minted %s %d", id, n+1))
	}, state.Members))
	must(st.Handle("refuse", func(context.Context, state.Call) error {
		return &state.Rejection{Code: "refused", Message: "always"}
	}, state.Members))
	must(st.Handle("fail", func(context.Context, state.Call) error {
		return errors.New("broken")
	}, state.Members))
}

// blobChunk is the interop State's ChunkSize, small so that blobs of a
// few hundred KiB have several chunks; TypeScript tests use the same.
const blobChunk = 64 << 10

// maxPeerBlob bounds the blobs kept/ takes and blob/ makes.
const maxPeerBlob = 4 << 20

// memBlob is a blob held in memory, as a BlobReader.
type memBlob struct {
	data   []byte
	digest [32]byte
	hashes [][32]byte
	// failPast, if set, fails every read past it.
	failPast int64
}

func (b *memBlob) Size() uint64       { return uint64(len(b.data)) }
func (b *memBlob) Digest() [32]byte   { return b.digest }
func (b *memBlob) Hashes() [][32]byte { return b.hashes }
func (b *memBlob) Close() error       { return nil }

func (b *memBlob) ReadAt(p []byte, off int64) (int, error) {
	if b.failPast > 0 && off >= b.failPast {
		return 0, errors.New("keywire-peer: the read is cut off here")
	}
	return bytes.NewReader(b.data).ReadAt(p, off)
}

func newMemBlob(data []byte) *memBlob {
	digest, hashes, err := state.HashBlob(context.Background(), bytes.NewReader(data), uint64(len(data)), blobChunk)
	if err != nil {
		panic(err)
	}
	return &memBlob{data: data, digest: digest, hashes: hashes}
}

// pattern serves blobs named blob/<size>: size bytes counting up from 0,
// wrapping at 256, up to maxPeerBlob; asked for a variant, it answers the
// variant reversed, as an application makes the form a variant names.
// Named corrupt/<size>, the same bytes with the last one flipped, under
// the hashes of the true ones. Named cut/<size>-<any>, the first read of
// each fails past its first chunk, so a client resumes it.
type pattern struct {
	mu  sync.Mutex
	cut map[string]bool
}

func (p *pattern) OpenBlob(_ context.Context, _ keywire.Peer, name string, variant []byte) (state.BlobReader, bool, error) {
	kind, n, _ := strings.Cut(name, "/")
	n, _, _ = strings.Cut(n, "-") // a suffix names one blob apart from others alike
	size, err := strconv.ParseUint(n, 10, 32)
	if err != nil || size > maxPeerBlob {
		return nil, false, nil
	}
	if len(variant) > 0 {
		out := slices.Clone(variant)
		slices.Reverse(out)
		return newMemBlob(out), true, nil
	}
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i)
	}
	b := newMemBlob(data)
	switch kind {
	case "corrupt":
		if size > 0 {
			data[size-1] ^= 0xff
		}
	case "cut":
		p.mu.Lock()
		defer p.mu.Unlock()
		if !p.cut[name] {
			p.cut[name] = true
			b.failPast = blobChunk
		}
	}
	return b, true, nil
}

// kept keeps blobs written under kept/, up to maxPeerBlob each and 256 of
// them, to read back, and up to 16 uploads in progress, by peer, prefix,
// size and digest, so that one cut off resumes. Under cut/, the first
// attempt of each upload fails after its first chunk.
type kept struct {
	mu      sync.Mutex
	blobs   map[string]*memBlob
	partial map[upload]*partial
	cut     map[upload]bool
}

type upload struct {
	peer   keywire.Key
	prefix string
	size   uint64
	digest [32]byte
}

type partial struct {
	data []byte
	held uint64
}

func (k *kept) BeginBlob(_ context.Context, peer keywire.Peer, prefix string, size uint64, digest [32]byte) (state.BlobUpload, error) {
	if size > maxPeerBlob {
		return nil, &state.Rejection{Code: "too_large", Message: "kept/ takes at most 4 MiB"}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	key := upload{peer.Key, prefix, size, digest}
	p := k.partial[key]
	if p == nil {
		if len(k.partial) >= 16 {
			return nil, &state.Rejection{Code: "busy", Message: "too many uploads in progress"}
		}
		p = &partial{data: make([]byte, size)}
		k.partial[key] = p
	}
	cut := prefix == "cut/" && !k.cut[key]
	k.cut[key] = true
	return &keptUpload{k: k, key: key, p: p, cut: cut}, nil
}

type keptUpload struct {
	k   *kept
	key upload
	p   *partial
	cut bool
}

func (u *keptUpload) Held() uint64 {
	u.k.mu.Lock()
	defer u.k.mu.Unlock()
	return u.p.held
}

func (u *keptUpload) WriteChunk(_ context.Context, index uint64, data []byte) error {
	if u.cut && index > 0 {
		return errors.New("keywire-peer: the upload is cut off here")
	}
	u.k.mu.Lock()
	defer u.k.mu.Unlock()
	off := index * blobChunk
	copy(u.p.data[off:], data)
	u.p.held = off + uint64(len(data))
	return nil
}

func (u *keptUpload) Commit(_ context.Context, hashes [][32]byte) (string, error) {
	u.k.mu.Lock()
	defer u.k.mu.Unlock()
	name := "kept/" + hex.EncodeToString(u.key.digest[:])
	if _, ok := u.k.blobs[name]; !ok && len(u.k.blobs) >= 256 {
		return "", &state.Rejection{Code: "full", Message: "too many blobs kept"}
	}
	delete(u.k.partial, u.key)
	delete(u.k.cut, u.key)
	u.k.blobs[name] = &memBlob{data: u.p.data, digest: u.key.digest, hashes: slices.Clone(hashes)}
	return name, nil
}

// Abort keeps what was written, for the next attempt.
func (u *keptUpload) Abort(context.Context) {}

func (k *kept) OpenBlob(_ context.Context, _ keywire.Peer, name string, _ []byte) (state.BlobReader, bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	b, ok := k.blobs[name]
	return b, ok, nil
}

// upper answers with its args in upper case.
type upper struct{}

func (upper) Query(_ context.Context, _ keywire.Peer, args []byte) ([]byte, error) {
	if len(args) == 0 {
		return nil, &state.Rejection{Code: "invalid", Message: "nothing to answer"}
	}
	return bytes.ToUpper(args), nil
}

// sharedGet answers with this Node's own replica of the shared row named
// by args: "live:" and its data, or "absent" when it has none or it is
// deleted, so a test can see that the Go participant converged too.
type sharedGet struct{ st *state.State }

func (q sharedGet) Query(ctx context.Context, _ keywire.Peer, args []byte) ([]byte, error) {
	r, ok, err := q.st.Get(ctx, sharedCollection.Name, string(args))
	switch {
	case err != nil:
		return nil, err
	case !ok:
		return []byte("absent"), nil
	}
	return append([]byte("live:"), r.Data...), nil
}

// echoChannel sends its payload, then each message back in upper case,
// until the client ends its side; payload "refuse" is refused.
func echoChannel(ctx context.Context, _ keywire.Peer, payload []byte, ch state.Channel) error {
	if string(payload) == "refuse" {
		return &state.Rejection{Code: "refused", Message: "refused"}
	}
	if err := ch.Send(ctx, payload); err != nil {
		return err
	}
	for {
		data, err := ch.Recv(ctx)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := ch.Send(ctx, bytes.ToUpper(data)); err != nil {
			return err
		}
	}
}

// stateTraceObserver is the optional interop propagator. A successful opener
// sync necessarily sent its valid trace before sync_open. The query counts
// those exchanges for one hex peer key, or all peers for empty args.
type stateTraceObserver struct {
	mu    sync.Mutex
	peers [256]struct {
		key   string
		count uint64
	}
}

const interopTraceParent = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"

func (o *stateTraceObserver) Start(ctx context.Context, op observe.Op) (context.Context, observe.EndFunc) {
	if op.Name != "state.sync" {
		return ctx, func(observe.End) {}
	}
	var peer, side string
	for _, a := range op.Attrs {
		switch a.Key {
		case "peer":
			peer = a.Value.AsString()
		case "side":
			side = a.Value.AsString()
		}
	}
	return ctx, func(end observe.End) {
		if side != "opener" || end.Class != observe.ClassOK || len(peer) != 64 {
			return
		}
		o.mu.Lock()
		defer o.mu.Unlock()
		for i := range o.peers {
			if o.peers[i].key == peer || o.peers[i].key == "" {
				o.peers[i].key = peer
				o.peers[i].count++
				return
			}
		}
	}
}
func (*stateTraceObserver) Event(context.Context, observe.Event) {}
func (*stateTraceObserver) Inject(context.Context) observe.TraceContext {
	return observe.TraceContext{Parent: interopTraceParent, State: "keywire=interop"}
}
func (*stateTraceObserver) Extract(ctx context.Context, _ observe.TraceContext, _ observe.Peer) context.Context {
	return ctx
}
func (o *stateTraceObserver) completed(peer string) uint64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	var n uint64
	for _, p := range o.peers {
		if peer == "" || p.key == peer {
			n += p.count
		}
	}
	return n
}
