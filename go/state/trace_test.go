package state

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statepb"
	"github.com/openvandra/keywire/go/internal/statewire"
	"github.com/openvandra/keywire/go/observe"
	"github.com/openvandra/keywire/go/observe/observetest"
)

const traceParent = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"

type traceCase struct{ Why, Hex, Side, Request string }

func traceCases(t *testing.T) ([]traceCase, []traceCase) {
	t.Helper()
	b, e := os.ReadFile("../../testdata/vectors/state/trace.json")
	if e != nil {
		t.Fatal(e)
	}
	var v struct{ Valid, Refused []traceCase }
	if e = json.Unmarshal(b, &v); e != nil {
		t.Fatal(e)
	}
	return v.Valid, v.Refused
}
func traceEnvelope() *statepb.Envelope {
	return &statepb.Envelope{Version: 1, Body: &statepb.Envelope_Trace{Trace: &statepb.TraceContext{Parent: traceParent}}}
}
func TestTraceWireRefusals(t *testing.T) {
	_, cases := traceCases(t)
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			var o observe.Observer
			if enabled {
				o = new(observetest.Recorder)
			}
			s := openState(t, Options{Observer: o})
			must(s.HandleChannel("c", echoChannel, Members))
			p := newPair(t, s)
			for _, tc := range cases {
				if tc.Side != "opener" {
					continue
				}
				t.Run(tc.Why, func(t *testing.T) {
					b, e := hex.DecodeString(tc.Hex)
					if e != nil {
						t.Fatal(e)
					}
					x := raw(t, p.member, p.node, nil)
					if _, e = x.st.Write(b); e != nil {
						t.Fatal(e)
					}
					if tc.Why == "trace ends without request" {
						_ = x.st.CloseWrite()
					}
					if c := resetCode(t, x); c != 0 {
						t.Fatalf("reset %d", c)
					}
				})
			}
		})
	}
}
func TestTraceResponderRefused(t *testing.T) {
	_, cases := traceCases(t)
	for _, tc := range cases {
		if tc.Side != "responder" {
			continue
		}
		t.Run(tc.Why, func(t *testing.T) {
			b, _ := hex.DecodeString(tc.Hex)
			w := newWorld(t)
			s := openState(t, Options{})
			ext := s.Extension()
			reset := make(chan int, 1)
			ext.Serve = func(_ *keywire.Conn, st *keywire.Stream) {
				x := newConv(st, 4096, statewire.NewDecoder(statewire.Counts{}))
				_, _, _ = x.r.Read()
				_, _ = st.Write(b)
				var one [1]byte
				_, err := st.Read(one[:])
				var re *keywire.ResetError
				if errors.As(err, &re) {
					reset <- int(re.Code)
				} else {
					reset <- -1
				}
			}
			node := w.startExts(w.owner("Node"), s, keywire.Config{}, ext)
			member := w.start(w.member("Member"), openState(t, Options{}))
			connect(t, member, node)
			cl := client(t, member, node)
			if tc.Why == "trace from responder" {
				_, _ = cl.Info(t.Context())
			} else {
				ch, e := cl.OpenChannel(t.Context(), "c", nil)
				if e != nil {
					t.Fatal(e)
				}
				_, _ = ch.Recv(t.Context())
			}
			select {
			case c := <-reset:
				if c != 0 {
					t.Fatalf("reset %d", c)
				}
			case <-time.After(time.Second):
				t.Fatal("no reset")
			}
		})
	}
}
func TestTraceSingleDeadline(t *testing.T) {
	for _, kind := range []string{"trickled trace", "request after trace"} {
		t.Run(kind, func(t *testing.T) {
			p := newPair(t, nodeWith(t, Options{RequestTimeout: time.Second}))
			x := raw(t, p.member, p.node, nil)
			start := time.Now()
			b := statewire.Encode(traceEnvelope())
			_, _ = x.st.Write(b[:8])
			time.Sleep(650 * time.Millisecond)
			if kind == "request after trace" {
				_, _ = x.st.Write(b[8:])
				_, _ = x.st.Write([]byte{0, 0})
			} else {
				_, _ = x.st.Write(b[8:9])
			}
			if c := resetCode(t, x); c != 0 {
				t.Fatalf("reset %d", c)
			}
			if d := time.Since(start); d > 1450*time.Millisecond || d < 900*time.Millisecond {
				t.Fatalf("deadline restarted: %v", d)
			}
		})
	}
}

type traceRecorder struct {
	observetest.Recorder
	mu       sync.Mutex
	contexts [64]context.Context
	next     int
	peers    []observe.Peer
}
type traceValues struct {
	context.Context
	values context.Context
}

func (c traceValues) Value(k any) any {
	if v := c.values.Value(k); v != nil {
		return v
	}
	return c.Context.Value(k)
}
func (r *traceRecorder) Inject(ctx context.Context) observe.TraceContext {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.next++
	if r.next >= len(r.contexts) {
		panic("test propagation table full")
	}
	r.contexts[r.next] = ctx
	return observe.TraceContext{Parent: fmt.Sprintf("00-0123456789abcdef0123456789abcdef-%016x-01", r.next)}
}
func (r *traceRecorder) Extract(ctx context.Context, tc observe.TraceContext, p observe.Peer) context.Context {
	r.Recorder.Extract(ctx, tc, p)
	var id int
	_, _ = fmt.Sscanf(tc.Parent[36:52], "%x", &id)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.peers) >= 64 {
		panic("test peer table full")
	}
	r.peers = append(r.peers, p)
	if id > 0 && id < len(r.contexts) && r.contexts[id] != nil {
		return traceValues{ctx, r.contexts[id]}
	}
	return ctx
}
func TestTraceRecorderParentAndGuest(t *testing.T) {
	for _, guest := range []bool{false, true} {
		t.Run(fmt.Sprint(guest), func(t *testing.T) {
			r := new(traceRecorder)
			s := openState(t, Options{Observer: r})
			access := Members
			if guest {
				access = Guests
			}
			must(s.Handle("run", func(context.Context, Call) error { return nil }, access))
			var cl *Client
			if guest {
				cl = newGuestWorld(t, s).cl
			} else {
				cl = newPair(t, s).cl
			}
			cl.observer = r
			if e := cl.Command(t.Context(), newID(), "run", nil); e != nil {
				t.Fatal(e)
			}
			waitFor(t, func() bool { return s.serving.Load() == 0 })
			hs, rs := r.Spans("state.handler"), r.Spans("state.request")
			if len(hs) != 1 || len(rs) != 1 {
				t.Fatal("missing spans")
			}
			found := false
			for p := hs[0].Parent; p != nil; p = p.Parent {
				if p == rs[0] {
					found = true
				}
			}
			if !found {
				t.Fatal("handler not descendant of request")
			}
			want := "member"
			if guest {
				want = "guest"
			}
			r.mu.Lock()
			peers := append([]observe.Peer(nil), r.peers...)
			r.mu.Unlock()
			if len(peers) != 1 || peers[0].Role != want {
				t.Fatalf("Extract peers %+v", peers)
			}
			if p := r.Problems(false); len(p) != 0 {
				t.Fatal(p)
			}
		})
	}
}
func TestTraceInjectOmission(t *testing.T) {
	for _, tc := range []observe.TraceContext{{}, {State: "a=b"}, {Parent: "bad"}, {Parent: traceParent, State: "a=b,a=c"}, {Parent: traceParent}} {
		t.Run(fmt.Sprint(tc), func(t *testing.T) {
			r := new(observetest.Recorder)
			p := newPair(t, openState(t, Options{Observer: r}))
			p.cl.observer = &observetest.Recorder{Trace: tc}
			if _, e := p.cl.Info(t.Context()); e != nil {
				t.Fatal(e)
			}
			want := 0
			if observe.CheckTrace(tc) == nil {
				want = 1
			}
			if len(r.Extracted()) != want {
				t.Fatal("unexpected trace sent")
			}
		})
	}
	t.Run("nil Observer", func(t *testing.T) {
		r := new(observetest.Recorder)
		p := newPair(t, openState(t, Options{Observer: r}))
		if _, e := p.cl.Info(t.Context()); e != nil {
			t.Fatal(e)
		}
		if len(r.Extracted()) != 0 {
			t.Fatal("trace without Observer")
		}
	})
}
func TestTraceOutboundSync(t *testing.T) {
	r := &observetest.Recorder{Trace: observe.TraceContext{Parent: traceParent}}
	o := Options{Observer: r, Collections: []Collection{kvCol}}
	s := openState(t, o)
	p := newPair(t, s, o)
	put(t, p.member.st, "kv", "k", "v")
	waitValue(t, s, "kv", "k", "v")
	if len(r.Extracted()) == 0 {
		t.Fatal("sync sent no trace")
	}
}

func TestTraceEveryClientRequest(t *testing.T) {
	w := newWorld(t)
	s := openState(t, Options{})
	ext := s.Extension()
	seen := make(chan int, 1)
	ext.Serve = func(_ *keywire.Conn, st *keywire.Stream) {
		defer func() { _ = st.Close() }()
		r := statewire.NewReader(st, 4096, statewire.NewDecoder(statewire.Counts{PageEntries: 4, MaxCollections: 2}))
		h, e := r.ReadHead(64, statewire.VersionRequired)
		if e != nil || h.Body != statewire.BodyTrace {
			seen <- -1
			return
		}
		h, e = r.ReadHead(64, statewire.VersionForbidden)
		if e != nil {
			seen <- -1
			return
		}
		seen <- h.Body
	}
	node := w.startExts(w.owner("Node"), s, keywire.Config{}, ext)
	member := w.start(w.member("Member"), openState(t, Options{}))
	connect(t, member, node)
	cl := client(t, member, node)
	cl.observer = &observetest.Recorder{Trace: observe.TraceContext{Parent: traceParent}}
	requests := []*statepb.Envelope{
		{Body: &statepb.Envelope_Info{Info: &statepb.InfoRequest{}}},
		{Body: &statepb.Envelope_Subscribe{Subscribe: &statepb.Subscribe{}}},
		{Body: &statepb.Envelope_SubscribeLog{SubscribeLog: &statepb.SubscribeLog{}}},
		{Body: &statepb.Envelope_ReadLog{ReadLog: &statepb.ReadLog{}}},
		{Body: &statepb.Envelope_Command{Command: &statepb.Command{Id: make([]byte, 16)}}},
		{Body: &statepb.Envelope_Query{Query: &statepb.Query{}}},
		{Body: &statepb.Envelope_ReadBlob{ReadBlob: &statepb.ReadBlob{}}},
		{Body: &statepb.Envelope_WriteBlob{WriteBlob: &statepb.WriteBlob{}}},
		{Body: &statepb.Envelope_OpenChannel{OpenChannel: &statepb.OpenChannel{}}},
		{Body: &statepb.Envelope_ReadOutcome{ReadOutcome: &statepb.ReadOutcome{}}},
	}
	for i, req := range requests {
		x, e := cl.open(t.Context(), req)
		if e != nil {
			t.Fatal(e)
		}
		want := i + 2
		if i == 9 {
			want = 12
		}
		select {
		case body := <-seen:
			if body != want {
				t.Fatalf("body %d, want %d", body, want)
			}
		case <-time.After(time.Second):
			t.Fatal("no request")
		}
		x.st.Reset(keywire.CodeCancel)
	}
}
func TestTraceGuestCannotSync(t *testing.T) {
	r := new(observetest.Recorder)
	s := openState(t, Options{Observer: r})
	must(s.Handle("guest", func(context.Context, Call) error { return nil }, Guests))
	g := newGuestWorld(t, s)
	st, e := g.guest.OpenExtensionStream(t.Context(), DefaultService)
	if e != nil {
		t.Fatal(e)
	}
	defer st.Reset(keywire.CodeCancel)
	x := newConv(st, 4096, statewire.NewDecoder(statewire.Counts{}))
	if e = x.w.Write(traceEnvelope()); e != nil {
		t.Fatal(e)
	}
	if e = x.w.Write(&statepb.Envelope{Body: &statepb.Envelope_SyncOpen{SyncOpen: &statepb.SyncSummary{}}}); e != nil {
		t.Fatal(e)
	}
	if c := resetCode(t, x); c != codeRefused {
		t.Fatalf("guest sync reset %d", c)
	}
	if len(r.Extracted()) != 1 {
		t.Fatal("guest context not extracted")
	}
}

func TestTraceValidVectorsWithoutObserver(t *testing.T) {
	cases, _ := traceCases(t)
	p := newPair(t, nodeWith(t, Options{}))
	for _, tc := range cases {
		t.Run(tc.Why, func(t *testing.T) {
			b, e := hex.DecodeString(tc.Hex)
			if e != nil {
				t.Fatal(e)
			}
			x := raw(t, p.member, p.node, nil)
			if _, e = x.st.Write(b); e != nil {
				t.Fatal(e)
			}
			env, _, e := x.r.Read()
			if e != nil || (tc.Request == "info" && env.GetInfoResult() == nil) || (tc.Request == "sync_open" && env.GetSyncSummary() == nil) {
				t.Fatalf("answer %v, %v", env, e)
			}
		})
	}
}

// An invalid second head is rejected before role checks and extraction, even
// on a member that cannot serve owned requests.
func TestTraceNonRequestBeforeRouting(t *testing.T) {
	_, cases := traceCases(t)
	var data []byte
	for _, tc := range cases {
		if tc.Why == "non-request after trace" {
			data, _ = hex.DecodeString(tc.Hex)
		}
	}
	if data == nil {
		t.Fatal("missing vector")
	}
	for _, member := range []bool{false, true} {
		t.Run(fmt.Sprint(member), func(t *testing.T) {
			r := new(observetest.Recorder)
			a := openState(t, Options{Observer: r})
			b := openState(t, Options{Observer: r})
			w := newWorld(t)
			owner := w.start(w.owner("Node"), a)
			other := w.start(w.member("Member"), b)
			connect(t, other, owner)
			from, to := other, owner
			if member {
				from, to = owner, other
			}
			x := raw(t, from, to, nil)
			if _, err := x.st.Write(data); err != nil {
				t.Fatal(err)
			}
			if c := resetCode(t, x); c != 0 {
				t.Fatalf("reset %d", c)
			}
			if len(r.Extracted()) != 0 {
				t.Fatal("invalid second head reached Extract")
			}
		})
	}
}
