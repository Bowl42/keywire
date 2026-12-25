package state

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statewire"
	"google.golang.org/protobuf/encoding/protowire"
)

// These tests hold a request's admission (spec/state.md, 5.1): a command,
// query or channel open is read up to its payload, checked against its
// registration's cap and admitted by its Admit before any of the payload
// is read, and every admission is released once.

// quota is an Admit that counts what it admitted and released: the
// declared bytes held, at most bound if set, refusing with refuse if
// set.
type quota struct {
	mu       sync.Mutex
	asked    int
	admitted int
	released int
	twice    int
	held     int
	most     int
	bound    int
	refuse   error
	routes   []string
	// onRelease, if set, runs at each release.
	onRelease func()
}

func (q *quota) admit(_ context.Context, _ keywire.Peer, route string, n int) (func(), error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.asked++
	q.routes = append(q.routes, route)
	if q.refuse != nil {
		return nil, q.refuse
	}
	if q.bound > 0 && q.held+n > q.bound {
		return nil, &Rejection{Code: "over_quota", Message: "too much held"}
	}
	q.admitted++
	q.held += n
	q.most = max(q.most, q.held)
	calls := 0
	return func() {
		if q.onRelease != nil {
			q.onRelease()
		}
		q.mu.Lock()
		defer q.mu.Unlock()
		if calls++; calls > 1 {
			q.twice++
			return
		}
		q.released++
		q.held -= n
	}, nil
}

func (q *quota) counts() (asked, admitted, released, twice, held int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.asked, q.admitted, q.released, q.twice, q.held
}

// settled waits until every admission was released, and fails if one
// was released twice or more than admitted.
func (q *quota) settled(t *testing.T, admitted int) {
	t.Helper()
	waitFor(t, func() bool { _, a, r, _, _ := q.counts(); return a == admitted && r == a })
	time.Sleep(20 * time.Millisecond)
	if _, a, r, twice, held := q.counts(); a != admitted || r != a || twice != 0 || held != 0 {
		t.Fatalf("admitted %d, released %d, twice %d, %d bytes held; want %d each once", a, r, twice, held, admitted)
	}
}

// head is the first message of a request as it travels up to its payload,
// which declares size bytes: body is the Envelope's body field, before
// the body's fields before the payload, field the payload's.
func head(body protowire.Number, before []byte, field protowire.Number, size int) []byte {
	inner := protowire.AppendTag(append([]byte{}, before...), field, protowire.BytesType)
	inner = protowire.AppendVarint(inner, uint64(size))
	m := protowire.AppendTag([]byte{0x08, statewire.Version}, body, protowire.BytesType)
	m = protowire.AppendVarint(m, uint64(len(inner)+size))
	m = append(m, inner...)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(m)+size)), m...)
}

func lenField(num protowire.Number, b []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, num, protowire.BytesType), b)
}

func queryHead(name string, size int) []byte {
	return head(statewire.BodyQuery, lenField(1, []byte(name)), 2, size)
}

func channelHead(name string, size int) []byte {
	return head(statewire.BodyOpenChannel, lenField(1, []byte(name)), 2, size)
}

func commandHead(name string, size int) []byte {
	id := newID()
	return head(statewire.BodyCommand, append(lenField(1, id[:]), lenField(2, []byte(name))...), 3, size)
}

// rawAnswer writes b on a stream of its own from p's member and returns
// the Node's first answer, its Failure code and message, or the error
// reading it.
func rawAnswer(t *testing.T, p *pair, b []byte) (string, string, error) {
	t.Helper()
	x := raw(t, p.member, p.node, nil)
	if _, err := x.st.Write(b); err != nil {
		t.Fatal(err)
	}
	defer x.st.Reset(keywire.CodeCancel)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	defer context.AfterFunc(ctx, func() { x.st.Reset(keywire.CodeCancel) })()
	env, _, err := x.r.Read()
	if err != nil {
		return "", "", err
	}
	f := env.GetFailure()
	return f.GetCode(), f.GetMessage(), nil
}

// capped is a Node serving query, channel and command "r", each capped at
// n bytes and admitted by q.
func capped(t *testing.T, n int, q *quota, opts Options) *State {
	t.Helper()
	return nodeWith(t, opts, func(s *State) {
		must(s.HandleQuery("r", echo{}, Members, WithMaxPayload(n), WithAdmit(q.admit)))
		must(s.HandleChannel("r", func(ctx context.Context, _ keywire.Peer, payload []byte, ch Channel) error {
			return ch.Send(ctx, payload)
		}, Members, WithMaxPayload(n), WithAdmit(q.admit)))
		must(s.Handle("r", func(context.Context, Call) error { return nil }, Members, WithMaxPayload(n), WithAdmit(q.admit)))
	})
}

// openRecv opens channel name with payload and returns its first message.
func openRecv(ctx context.Context, cl *Client, name string, payload []byte) ([]byte, error) {
	ch, err := cl.OpenChannel(ctx, name, payload)
	if err != nil {
		return nil, err
	}
	defer func() { _ = ch.Close() }()
	return ch.Recv(ctx)
}

// A route's cap takes a payload of n bytes and answers too_large to one
// of n+1, for a query, a channel open and a command.
func TestMaxPayloadCapsEachRoute(t *testing.T) {
	const n = 8
	q := &quota{}
	p := newPair(t, capped(t, n, q, Options{}))
	ctx := testCtx(t)
	at, past := bytes.Repeat([]byte{'a'}, n), bytes.Repeat([]byte{'a'}, n+1)
	if got, err := p.cl.Query(ctx, "r", at); err != nil || len(got) != n {
		t.Fatalf("a query of n: %q %v", got, err)
	}
	if _, err := p.cl.Query(ctx, "r", past); failureCode(err) != "too_large" {
		t.Fatalf("a query of n+1: %v", err)
	}
	if got, err := openRecv(ctx, p.cl, "r", at); err != nil || !bytes.Equal(got, at) {
		t.Fatalf("a channel open of n: %q %v", got, err)
	}
	if _, err := openRecv(ctx, p.cl, "r", past); failureCode(err) != "too_large" {
		t.Fatalf("a channel open of n+1: %v", err)
	}
	if err := p.cl.Command(ctx, newID(), "r", at); err != nil {
		t.Fatalf("a command of n: %v", err)
	}
	if err := p.cl.Command(ctx, newID(), "r", past); failureCode(err) != "too_large" {
		t.Fatalf("a command of n+1: %v", err)
	}
	// An empty payload declares 0, and is admitted as such.
	if err := p.cl.Command(ctx, newID(), "r", nil); err != nil {
		t.Fatalf("a command of no payload: %v", err)
	}
	// Only those within the cap reached Admit.
	q.settled(t, 4)
	if asked, _, _, _, _ := q.counts(); asked != 4 {
		t.Fatalf("Admit asked %d times, want 4", asked)
	}
}

// WithMaxPayload takes 1 to the kind's own limit, defaulting to it;
// WithAdmit needs a function; logs and blobs take neither, and commands
// no Compressed.
func TestHandleOptionsAreChecked(t *testing.T) {
	s := openState(t, Options{Limits: Limits{MaxPayload: 1000, MaxQueryArgs: 100}})
	src, h := echo{}, func(context.Context, keywire.Peer, []byte, Channel) error { return nil }
	cmd := func(context.Context, Call) error { return nil }
	for i, err := range []error{
		s.HandleQuery("q0", src, Members, WithMaxPayload(0)),
		s.HandleQuery("q1", src, Members, WithMaxPayload(101)),
		s.HandleQuery("q2", src, Members, WithMaxPayload(-1)),
		s.HandleChannel("c0", h, Members, WithMaxPayload(0)),
		s.HandleChannel("c1", h, Members, WithMaxPayload(1001)),
		s.Handle("x0", cmd, Members, WithMaxPayload(0)),
		s.Handle("x1", cmd, Members, WithMaxPayload(1001)),
		s.Handle("x2", cmd, Members, Compressed()),
		s.Handle("x3", cmd, Members, WithAdmit(nil)),
		s.HandleQuery("q3", src, Members, WithAdmit(nil)),
		s.HandleLogs("l", logSourceFunc(nil), Members, WithMaxPayload(1)),
		s.HandleLogs("l", logSourceFunc(nil), Members, WithAdmit((&quota{}).admit)),
		s.HandleBlobs("b", blobSourceFunc(nil), Members, WithMaxPayload(1)),
	} {
		if err == nil {
			t.Errorf("option %d taken", i)
		}
	}
	q := &quota{}
	for i, err := range []error{
		s.HandleQuery("q", src, Members, WithMaxPayload(1)),
		s.HandleQuery("qq", src, Members, WithMaxPayload(100), WithAdmit(q.admit), Compressed()),
		s.HandleChannel("c", h, Members, WithMaxPayload(1000)),
		s.Handle("x", cmd, Members, WithMaxPayload(1000), WithAdmit(q.admit)),
		s.Handle("y", cmd, Members),
	} {
		if err != nil {
			t.Errorf("option %d: %v", i, err)
		}
	}
	if s.reg.queries["q"].maxPayload != 1 || s.reg.commands["y"].maxPayload != 1000 || s.reg.queries["qq"].maxPayload != 100 {
		t.Fatal("caps not as registered")
	}
	if s.reg.commands["x"].admit == nil || s.reg.commands["y"].admit != nil {
		t.Fatal("admits not as registered")
	}
}

type logSourceFunc func()

func (logSourceFunc) ReadLog(context.Context, keywire.Peer, string, uint64, int, int) (LogPage, error) {
	return LogPage{}, nil
}

type blobSourceFunc func()

func (blobSourceFunc) OpenBlob(context.Context, keywire.Peer, string, []byte) (BlobReader, bool, error) {
	return nil, false, nil
}

// A request declaring more than its route's cap is answered too_large
// with nothing of its payload sent: the Node reads none of it, nor waits
// for it. Its payload is allocated nowhere, as the process's allocations
// while many such requests are answered show.
func TestPastTheCapReadsAndHoldsNoPayload(t *testing.T) {
	q := &quota{}
	p := newPair(t, capped(t, 8, q, Options{}))
	const declared = 500 << 10
	heads := [][]byte{queryHead("r", 60<<10), channelHead("r", declared), commandHead("r", declared)}
	for _, b := range heads {
		if code, _, err := rawAnswer(t, p, b); err != nil || code != "too_large" {
			t.Fatalf("answer %q %v", code, err)
		}
	}
	// allocated is what the process allocates while the Node answers
	// rounds of channel opens and commands declaring size bytes.
	const rounds = 16
	allocated := func(size int) uint64 {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		for range rounds {
			for _, b := range [][]byte{channelHead("r", size), commandHead("r", size)} {
				if code, _, err := rawAnswer(t, p, b); err != nil || code != "too_large" {
					t.Fatalf("answer %q %v", code, err)
				}
			}
		}
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	small, large := allocated(9), allocated(declared)
	// Buffering each payload would allocate 2 × rounds × 500 KiB (16 MiB)
	// more.
	if large > small+2<<20 {
		t.Fatalf("%d bytes allocated answering %d requests of %d-byte payloads unsent, %d of 9-byte ones", large, 2*rounds, declared, small)
	}
	t.Logf("%d bytes allocated answering %d requests of %d-byte payloads unsent, %d of 9-byte ones", large, 2*rounds, declared, small)
	if asked, _, _, _, _ := q.counts(); asked != 0 {
		t.Fatalf("Admit asked %d times", asked)
	}
}

// An Admit's refusal is answered with nothing of the payload sent: a
// *Rejection's code and message reach the peer, any other error is
// internal, and Admit sees the route and the declared length.
func TestAdmitRefusalReadsNoPayload(t *testing.T) {
	q := &quota{refuse: &Rejection{Code: "over_quota", Message: "try later"}}
	p := newPair(t, capped(t, 1000, q, Options{}))
	for _, b := range [][]byte{queryHead("r", 1000), channelHead("r", 1000), commandHead("r", 1000)} {
		code, msg, err := rawAnswer(t, p, b)
		if err != nil || code != "over_quota" || msg != "try later" {
			t.Fatalf("answer %q %q %v", code, msg, err)
		}
	}
	ctx := testCtx(t)
	var f *Failure
	if _, err := p.cl.Query(ctx, "r", []byte("x")); !errors.As(err, &f) || f.Code != "over_quota" || f.Message != "try later" {
		t.Fatalf("a client's query: %v", err)
	}
	if _, err := openRecv(ctx, p.cl, "r", []byte("x")); !errors.As(err, &f) || f.Code != "over_quota" {
		t.Fatalf("a client's channel open: %v", err)
	}
	if err := p.cl.Command(ctx, newID(), "r", []byte("x")); !errors.As(err, &f) || f.Code != "over_quota" {
		t.Fatalf("a client's command: %v", err)
	}
	q.mu.Lock()
	q.refuse = errors.New("broken")
	q.mu.Unlock()
	if _, err := p.cl.Query(ctx, "r", []byte("x")); failureCode(err) != "internal" {
		t.Fatalf("another error: %v", err)
	}
	if asked, admitted, _, _, _ := q.counts(); asked != 7 || admitted != 0 {
		t.Fatalf("asked %d, admitted %d", asked, admitted)
	}
	for _, r := range q.routes {
		if r != "r" {
			t.Fatalf("route %q", r)
		}
	}
}

// Admit sees the declared length of each request.
func TestAdmitSeesTheDeclaredLength(t *testing.T) {
	var mu sync.Mutex
	var seen []int
	admit := func(_ context.Context, _ keywire.Peer, _ string, n int) (func(), error) {
		mu.Lock()
		seen = append(seen, n)
		mu.Unlock()
		return nil, nil
	}
	node := nodeWith(t, Options{}, func(s *State) {
		must(s.HandleQuery("r", echo{}, Members, WithAdmit(admit)))
		must(s.Handle("r", func(context.Context, Call) error { return nil }, Members, WithAdmit(admit)))
	})
	p := newPair(t, node)
	ctx := testCtx(t)
	if _, err := p.cl.Query(ctx, "r", make([]byte, 300)); err != nil {
		t.Fatal(err)
	}
	if err := p.cl.Command(ctx, newID(), "r", nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if fmt.Sprint(seen) != "[300 0]" {
		t.Fatalf("declared %v", seen)
	}
}

// A peer that Access or Authorize refuses never reaches Admit: it holds
// no quota.
func TestUnauthorizedPeerNeverReachesAdmit(t *testing.T) {
	q := &quota{}
	a := newAuthz()
	node := capped(t, 1000, q, Options{Authorize: a.authorize})
	must(node.HandleQuery("nodes", echo{}, Nodes, WithAdmit(q.admit)))
	must(node.HandleChannel("nodes", func(context.Context, keywire.Peer, []byte, Channel) error { return nil }, Nodes, WithAdmit(q.admit)))
	must(node.Handle("nodes", func(context.Context, Call) error { return nil }, Nodes, WithAdmit(q.admit)))
	p := newPair(t, node)
	a.setDeny("r", true)
	ctx := testCtx(t)
	for _, name := range []string{"r", "nodes"} {
		if _, err := p.cl.Query(ctx, name, []byte("x")); failureCode(err) != "forbidden" {
			t.Fatalf("query %s: %v", name, err)
		}
		if _, err := openRecv(ctx, p.cl, name, []byte("x")); failureCode(err) != "forbidden" {
			t.Fatalf("channel %s: %v", name, err)
		}
		if err := p.cl.Command(ctx, newID(), name, []byte("x")); failureCode(err) != "forbidden" {
			t.Fatalf("command %s: %v", name, err)
		}
		// A refused peer is told forbidden even past the cap.
		if _, err := p.cl.Query(ctx, name, make([]byte, 2000)); failureCode(err) != "forbidden" {
			t.Fatalf("query %s past the cap: %v", name, err)
		}
	}
	if asked, _, _, _, _ := q.counts(); asked != 0 {
		t.Fatalf("Admit asked %d times", asked)
	}
}

// A release is called once after a handler that returns, for a query, a
// channel and a command, and after one refused while the handler ran.
func TestAdmitReleasesAfterTheHandler(t *testing.T) {
	q := &quota{}
	p := newPair(t, capped(t, 1000, q, Options{}))
	ctx := testCtx(t)
	if _, err := p.cl.Query(ctx, "r", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := openRecv(ctx, p.cl, "r", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := p.cl.Command(ctx, newID(), "r", []byte("x")); err != nil {
		t.Fatal(err)
	}
	q.settled(t, 3)
}

// servingRecovered is ext serving through a function that recovers a
// panic of its handlers, counting them.
func servingRecovered(ext keywire.Extension, panics *atomic.Int32) keywire.Extension {
	serve := ext.Serve
	ext.Serve = func(c *keywire.Conn, st *keywire.Stream) {
		defer func() {
			if recover() != nil {
				panics.Add(1)
				st.Reset(codeRefused)
			}
		}()
		serve(c, st)
	}
	return ext
}

// A handler's panic, recovered by what runs the State's serving, still
// releases its admission once.
func TestAdmitReleasesAfterAPanic(t *testing.T) {
	q := &quota{}
	node := nodeWith(t, Options{}, func(s *State) {
		must(s.HandleQuery("r", queryFunc(func(context.Context, keywire.Peer, []byte) ([]byte, error) {
			panic("the handler broke")
		}), Members, WithAdmit(q.admit)))
		must(s.HandleChannel("r", func(context.Context, keywire.Peer, []byte, Channel) error {
			panic("the handler broke")
		}, Members, WithAdmit(q.admit)))
	})
	var panics atomic.Int32
	w := newWorld(t)
	nk, mk := w.owner("Node"), w.member("Phone")
	p := &pair{w: w, node: w.startExts(nk, node, keywire.Config{}, servingRecovered(node.Extension(), &panics)), member: w.start(mk, openState(t, Options{}))}
	connect(t, p.member, p.node)
	p.cl = client(t, p.member, p.node)
	ctx := testCtx(t)
	if _, err := p.cl.Query(ctx, "r", []byte("x")); err == nil {
		t.Fatal("answered")
	}
	if _, err := openRecv(ctx, p.cl, "r", []byte("x")); err == nil {
		t.Fatal("answered")
	}
	waitFor(t, func() bool { return panics.Load() == 2 })
	q.settled(t, 2)
}

// An admitted request whose payload is cut short, or whose connection is
// lost mid-payload, is released once.
func TestAdmitReleasesAPayloadCutShort(t *testing.T) {
	q := &quota{}
	p := newPair(t, capped(t, 1000, q, Options{}))
	for i, b := range [][]byte{queryHead("r", 1000), channelHead("r", 1000), commandHead("r", 1000)} {
		x := raw(t, p.member, p.node, nil)
		if _, err := x.st.Write(append(b, make([]byte, 500)...)); err != nil {
			t.Fatal(err)
		}
		waitFor(t, func() bool { _, a, _, _, _ := q.counts(); return a == i+1 })
		_ = x.st.CloseWrite()
		if code := resetCode(t, x); code != codeInvalid {
			t.Fatalf("reset %d", code)
		}
		q.settled(t, i+1)
	}
	// The connection lost while the payload is still to come.
	x := raw(t, p.member, p.node, nil)
	if _, err := x.st.Write(append(commandHead("r", 1000), make([]byte, 10)...)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { _, a, _, _, _ := q.counts(); return a == 4 })
	c, ok := p.member.st.connTo(p.node.key.Public)
	if !ok {
		t.Fatal("not connected")
	}
	_ = c.Close()
	q.settled(t, 4)
}

// A request whose context ends while its handler runs, its connection
// lost, its channel reset or its peer refused by Reauthorize, is released
// only once the handler has returned.
func TestAdmitReleasesOnlyOnceTheHandlerReturned(t *testing.T) {
	q := &quota{}
	a := newAuthz()
	// Each release must follow its own handler's return: by the n-th
	// release, n handlers have returned.
	var running, returned, releases, violations atomic.Int32
	q.onRelease = func() {
		if n := releases.Add(1); returned.Load() < n {
			violations.Add(1)
		}
	}
	// lingering runs until ctx ends, and some time after.
	lingering := func(ctx context.Context) {
		running.Add(1)
		defer running.Add(-1)
		defer returned.Add(1)
		<-ctx.Done()
		time.Sleep(100 * time.Millisecond)
	}
	node := nodeWith(t, Options{Authorize: a.authorize}, func(s *State) {
		must(s.HandleQuery("r", queryFunc(func(ctx context.Context, _ keywire.Peer, _ []byte) ([]byte, error) {
			lingering(ctx)
			return nil, ctx.Err()
		}), Members, WithAdmit(q.admit)))
		must(s.HandleChannel("r", func(ctx context.Context, _ keywire.Peer, _ []byte, _ Channel) error {
			lingering(ctx)
			return ctx.Err()
		}, Members, WithAdmit(q.admit)))
		must(s.Handle("r", func(ctx context.Context, _ Call) error {
			lingering(ctx)
			return ctx.Err()
		}, Members, WithAdmit(q.admit)))
	})
	p := newPair(t, node)
	started := func(n int32) { t.Helper(); waitFor(t, func() bool { return running.Load() == n }) }

	// A channel the client abandons.
	ctx, cancel := context.WithCancel(testCtx(t))
	ch, err := p.cl.OpenChannel(ctx, "r", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	started(1)
	cancel()
	_, _ = ch.Recv(testCtx(t))
	q.settled(t, 1)

	// A query whose peer is refused while it runs.
	got := later(func() ([]byte, error) { return p.cl.Query(testCtx(t), "r", []byte("x")) })
	started(1)
	a.setDeny("r", true)
	if err := node.Reauthorize(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	requireForbidden(t, "query", got.get(t))
	q.settled(t, 2)
	a.setDeny("r", false)

	// A query and a command whose connection is lost while they run.
	q1 := later(func() ([]byte, error) { return p.cl.Query(testCtx(t), "r", []byte("x")) })
	c1 := later(func() ([]byte, error) { return nil, p.cl.Command(testCtx(t), newID(), "r", []byte("x")) })
	started(2)
	c, ok := p.member.st.connTo(p.node.key.Public)
	if !ok {
		t.Fatal("not connected")
	}
	_ = c.Close()
	q1.get(t)
	c1.get(t)
	q.settled(t, 4)
	if n := violations.Load(); n != 0 {
		t.Fatalf("%d releases before their handler returned", n)
	}
}

// Many requests at once through an Admit that holds at most a bound of
// declared bytes: what it holds never passes the bound, and returns to 0.
func TestAdmitConservesQuotaUnderLoad(t *testing.T) {
	const bound = 4 << 10
	q := &quota{bound: bound}
	node := nodeWith(t, Options{}, func(s *State) {
		slow := func() { time.Sleep(2 * time.Millisecond) }
		must(s.HandleQuery("r", queryFunc(func(_ context.Context, _ keywire.Peer, args []byte) ([]byte, error) {
			slow()
			return args, nil
		}), Members, WithMaxPayload(2000), WithAdmit(q.admit)))
		must(s.HandleChannel("r", func(ctx context.Context, _ keywire.Peer, payload []byte, ch Channel) error {
			slow()
			return ch.Send(ctx, payload)
		}, Members, WithMaxPayload(2000), WithAdmit(q.admit)))
		must(s.Handle("r", func(context.Context, Call) error { slow(); return nil }, Members, WithMaxPayload(2000), WithAdmit(q.admit)))
	})
	p := newPair(t, node)
	var wg sync.WaitGroup
	var ok, refused atomic.Int32
	for i := range 48 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx := testCtx(t)
			for j := range 4 {
				payload := make([]byte, 100+(i*37+j*101)%1900)
				var err error
				switch (i + j) % 3 {
				case 0:
					_, err = p.cl.Query(ctx, "r", payload)
				case 1:
					_, err = openRecv(ctx, p.cl, "r", payload)
				default:
					err = p.cl.Command(ctx, newID(), "r", payload)
				}
				switch code := failureCode(err); {
				case err == nil:
					ok.Add(1)
				case code == "over_quota" || code == "busy":
					refused.Add(1)
				default:
					t.Errorf("request: %v", err)
				}
			}
		}()
	}
	wg.Wait()
	_, admitted, _, _, _ := q.counts()
	q.settled(t, admitted)
	q.mu.Lock()
	most := q.most
	q.mu.Unlock()
	if most > bound || most == 0 || ok.Load() == 0 {
		t.Fatalf("held at most %d of %d; %d answered, %d refused", most, bound, ok.Load(), refused.Load())
	}
	t.Logf("held at most %d of %d; %d answered, %d refused", most, bound, ok.Load(), refused.Load())
}

// A request past the cap is refused before its payload even when the
// payload follows at once, and the stream is not reset: the Node drops
// what it did not read.
func TestPastTheCapAnswersWithThePayloadSent(t *testing.T) {
	q := &quota{}
	p := newPair(t, capped(t, 8, q, Options{}))
	x := raw(t, p.member, p.node, nil)
	if _, err := x.st.Write(append(queryHead("r", 9), make([]byte, 9)...)); err != nil {
		t.Fatal(err)
	}
	env, _, err := x.r.Read()
	if err != nil || env.GetFailure().GetCode() != "too_large" {
		t.Fatalf("answer %v %v", env, err)
	}
	if _, _, err := x.r.Read(); !errors.Is(err, io.EOF) {
		t.Fatalf("after the answer: %v", err)
	}
}

// A command whose payload is still to come when the State closes is
// reset, not waited for, and released.
func TestCloseResetsACommandMidPayload(t *testing.T) {
	q := &quota{}
	node := capped(t, 1000, q, Options{})
	p := newPair(t, node)
	x := raw(t, p.member, p.node, nil)
	if _, err := x.st.Write(append(commandHead("r", 1000), make([]byte, 10)...)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { _, a, _, _, _ := q.counts(); return a == 1 })
	start := time.Now()
	if err := node.Close(); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("Close took %v", took)
	}
	q.settled(t, 1)
}
