package discovery

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

var update = flag.Bool("update", false, "regenerate the discovery vectors")

// stalledWriter blocks every Write until the write deadline set on it
// passes; with none set, forever.
type stalledWriter struct {
	header   http.Header
	deadline atomic.Pointer[time.Time]
}

func (w *stalledWriter) Header() http.Header { return w.header }
func (w *stalledWriter) WriteHeader(int)     {}
func (w *stalledWriter) Write(b []byte) (int, error) {
	for {
		if d := w.deadline.Load(); d != nil && time.Now().After(*d) {
			return 0, errors.New("write deadline exceeded")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
func (w *stalledWriter) SetWriteDeadline(t time.Time) error { w.deadline.Store(&t); return nil }
func (w *stalledWriter) SetReadDeadline(time.Time) error    { return nil }

// A client that stops reading is cut at the write deadline, and its slot
// freed, whatever the answer: an error or a lookup.
func TestBlockedWriteReleasesItsSlot(t *testing.T) {
	r, err := New(Options{Limits: Limits{WriteTimeout: 100 * time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "/nearby", nil),
		httptest.NewRequest(http.MethodPut, "/nearby", nil),
		httptest.NewRequest(http.MethodPost, "/reach", strings.NewReader(`{"code":"ABCD2345"}`)),
	} {
		done := make(chan struct{})
		go func() {
			r.Handler().ServeHTTP(&stalledWriter{header: http.Header{}}, req)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s %s: a stalled reader held the request", req.Method, req.URL.Path)
		}
		if len(r.slots) != 0 {
			t.Fatal("a slot stayed taken")
		}
	}
}

// fullNodes are maxNearby Nodes with every field at its bound, the names
// of characters JSON escapes, or HTML escaping would.
func fullNodes() []jsonNode {
	out := make([]jsonNode, maxNearby)
	names := []string{strings.Repeat(`"`, 64), strings.Repeat(`\`, 64), strings.Repeat("<", 64), strings.Repeat("&>", 32)}
	for i := range out {
		n := Node{Name: names[i%len(names)], NetworkName: names[(i+1)%len(names)], Info: bytes.Repeat([]byte{0xff}, MaxInfo)}
		for j := range n.Key {
			n.Network[j], n.Key[j] = 0xab, 0xef
		}
		for j := range n.Node {
			n.Node[j] = 0xcd
		}
		out[i] = toJSON(n)
	}
	return out
}

type answerVector struct {
	Description string `json:"description"`
	MaxAnswer   int    `json:"maxAnswer"`
	Answer      string `json:"answer"`
}

// The largest nearby answer is written within maxAnswer, the bound the
// TypeScript client derives too; the vector holds it for that client.
func TestFullAnswerWithinBound(t *testing.T) {
	w := httptest.NewRecorder()
	writeJSON(w, fullNodes())
	body := w.Body.Bytes()
	if len(body) > maxAnswer {
		t.Fatalf("a full answer is %d bytes, past %d", len(body), maxAnswer)
	}
	if bytes.Contains(body, []byte("\\u003c")) || !bytes.Contains(body, []byte("<<<")) {
		t.Fatal("names were HTML-escaped")
	}
	var back []jsonNode
	if err := json.Unmarshal(body, &back); err != nil || len(back) != maxNearby {
		t.Fatal(err)
	}
	path := "../../testdata/vectors/discovery/answers.json"
	v := answerVector{Description: "The largest GET /nearby answer a Go relay writes (spec/discovery.md): 16 Nodes, every field at its bound, names of characters JSON escapes; maxAnswer bounds every answer.", MaxAnswer: maxAnswer, Answer: string(body)}
	want, _ := json.MarshalIndent(v, "", " ")
	want = append(want, '\n')
	if *update {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%s is stale: go test ./discovery -run FullAnswer -update", path)
	}
}

// gatedBody holds a body's read until released.
type gatedBody struct {
	r       io.Reader
	reading chan struct{}
	release chan struct{}
}

func (g *gatedBody) Read(p []byte) (int, error) {
	if g.reading != nil {
		close(g.reading)
		g.reading = nil
		<-g.release
	}
	return g.r.Read(p)
}

// A code that expires while its request's body is read is not found: the
// time is taken after the body.
func TestReachExpiresDuringTheBody(t *testing.T) {
	r, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{}
	r.now = c.now
	rs := &keywire.RelaySession{Name: "Synthetic"}
	r.Registered(rs)
	now := c.now()
	if r.apply(r.sessions[rs], &held{reach: "ABCD2345", reachUntil: now.Add(time.Minute)}, false, now) != StatusOK {
		t.Fatal("listing refused")
	}
	body := &gatedBody{r: strings.NewReader(`{"code":"ABCD2345"}`), reading: make(chan struct{}), release: make(chan struct{})}
	reading := body.reading
	req := httptest.NewRequest(http.MethodPost, "/reach", body)
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		r.Handler().ServeHTTP(w, req)
		close(done)
	}()
	<-reading
	c.add(time.Minute)
	close(body.release)
	<-done
	if w.Code != http.StatusNotFound {
		t.Fatalf("a code expired during its body: %d", w.Code)
	}
}

// Normalising allocates nothing for input past a code's length, however
// long.
func TestNormalizeReachBounded(t *testing.T) {
	long := strings.Repeat("a", 1<<20)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for range 8 {
		if NormalizeReach(long) != "" {
			t.Fatal("a long input read as a code")
		}
	}
	runtime.ReadMemStats(&after)
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 64<<10 {
		t.Fatalf("normalising 1 MiB eight times allocated %d bytes", grew)
	}
	if NormalizeReach("abcd-2345 2") != "" || NormalizeReach("ABCD234é") != "" {
		t.Fatal("a ninth character or a non-ASCII one was taken")
	}
}

// A Node registering again with the same key replaces its session: the
// old session's end leaves the new session's listing.
func TestSessionReplacementAtARelay(t *testing.T) {
	f := newFixture(t, Options{})
	a := newNode(t, f, "Synthetic A")
	if s := a.list(t, wireListing{reach: "ABCD2345", reachTTL: time.Minute}); s != StatusOK {
		t.Fatal(s)
	}
	cfg := a.kit.Config()
	cfg.App = "discovery.test"
	cfg.Relays = func() []string { return []string{f.url} }
	cfg.LoopbackSecretFile = filepath.Join(t.TempDir(), "loopback-secret")
	again, err := keywire.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = again.Close() })
	b := &node{kit: a.kit, net: again}
	b.reg = b.waitRegistered(t)
	if s := b.list(t, wireListing{nearby: true, reach: "WXYZ2345", reachTTL: time.Minute}); s != StatusOK {
		t.Fatal(s)
	}
	eventually(t, "the old session to end", func() bool {
		f.d.mu.Lock()
		defer f.d.mu.Unlock()
		return len(f.d.sessions) == 1
	})
	if f.holds("ABCD2345") != "" {
		t.Fatal("the replaced session's code is found")
	}
	if f.holds("WXYZ2345") != "Synthetic A" || f.listed() != 1 {
		t.Fatal("the replacing session's listing went with the old session")
	}
}

// answeringDiscovery answers every listing with raw bytes, or not at all.
type answeringDiscovery struct {
	*Relay
	raw   []byte
	quiet bool
	n     atomic.Int32
}

func (a *answeringDiscovery) Serve(rs *keywire.RelaySession, st *keywire.Stream) {
	a.n.Add(1)
	if a.quiet {
		_ = st.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.Copy(io.Discard, st)
		buf := make([]byte, 1)
		_, _ = st.Read(buf)
		st.Reset(keywire.CodeCancel)
		return
	}
	_, _ = st.Write(a.raw)
	_ = st.Close()
}

// A malformed or late result counts as BUSY: retried, reported never.
func TestPublishRetriesMalformedAndLateResults(t *testing.T) {
	for name, fake := range map[string]*answeringDiscovery{
		"malformed": {raw: frame([]byte{0x08, 0x09})},
		"trailing":  {raw: append(encodeResult(StatusOK, ""), 0)},
		"late":      {quiet: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, Options{})
			d, _ := New(Options{})
			fake.Relay = d
			relay, err := keywire.NewRelay(relayConfig(d, fake))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = relay.Close() })
			var h http.Handler = relay
			f.handler.Store(&h)
			a := newNode(t, f, "Synthetic A")
			var reported atomic.Int32
			p := newPublisher(t, a, PublisherOptions{OnError: func(string, error) { reported.Add(1) }})
			_, _ = p.Publish(Listing{Nearby: true})
			eventually(t, "a retry", func() bool { return fake.n.Load() >= 2 })
			if reported.Load() != 0 {
				t.Fatal("a transient answer was reported")
			}
		})
	}
}
