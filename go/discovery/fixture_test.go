package discovery

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/nodekit"
)

func init() {
	defaultLimits.ListingTimeout = 500 * time.Millisecond
	defaultLimits.BodyTimeout = 300 * time.Millisecond
	defaultPublisher.Timeout = 500 * time.Millisecond
	defaultPublisher.Backoff = 50 * time.Millisecond
	defaultPublisher.MaxBackoff = 200 * time.Millisecond
}

// relayConfig serves svc as discovery, d resolving client addresses.
func relayConfig(d *Relay, svc keywire.RelayService) keywire.RelayConfig {
	return keywire.RelayConfig{ClientAddr: d.ClientAddr, Services: map[byte]keywire.RelayService{keywire.DiscoveryService: svc}}
}

// clock is a time a test moves.
type clock struct {
	mu  sync.Mutex
	off time.Duration
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.off)
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.off += d
}

// fixture is a relay serving discovery over HTTP.
type fixture struct {
	d       *Relay
	relay   *keywire.Relay
	server  *httptest.Server
	url     string
	clock   *clock
	handler atomic.Pointer[http.Handler]
	mu      sync.Mutex
	answers []Status
}

func newFixture(t *testing.T, opts Options, wrap ...func(http.Handler) http.Handler) *fixture {
	t.Helper()
	f := &fixture{clock: &clock{}}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { (*f.handler.Load()).ServeHTTP(w, req) }))
	f.url = "ws" + strings.TrimPrefix(f.server.URL, "http") + "/"
	t.Cleanup(f.server.Close)
	f.start(t, opts, wrap...)
	return f
}

// start serves a fresh relay and module at the fixture's URL.
func (f *fixture) start(t *testing.T, opts Options, wrap ...func(http.Handler) http.Handler) {
	t.Helper()
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	d.now = f.clock.now
	d.answered = func(_ *keywire.RelaySession, s Status) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.answers = append(f.answers, s)
	}
	relay, err := keywire.NewRelay(relayConfig(d, d))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Close() })
	mux := http.NewServeMux()
	mux.Handle("/nearby", d.Handler())
	mux.Handle("/reach", d.Handler())
	mux.Handle("/", relay)
	var h http.Handler = mux
	for _, w := range wrap {
		h = w(h)
	}
	f.d, f.relay = d, relay
	f.handler.Store(&h)
}

func (f *fixture) statuses() []Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Status(nil), f.answers...)
}

// node is a Node registered at the fixture's relay.
type node struct {
	kit *nodekit.Node
	net *keywire.Network
	reg keywire.RelayRegistration
}

func newNode(t *testing.T, f *fixture, name string) *node {
	t.Helper()
	kit, err := nodekit.Open(nodekit.MemoryIdentity(), keywire.MemoryRosterStore(), nodekit.Self{Name: name}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := kit.Config()
	cfg.App = "discovery.test"
	cfg.Relays = func() []string { return []string{f.url} }
	cfg.LoopbackSecretFile = filepath.Join(t.TempDir(), "loopback-secret")
	n, err := keywire.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	nd := &node{kit: kit, net: n}
	nd.reg = nd.waitRegistered(t)
	return nd
}

func (nd *node) waitRegistered(t *testing.T) keywire.RelayRegistration {
	t.Helper()
	w, err := nd.net.WatchRelays(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.After(10 * time.Second)
	for {
		if regs := w.Registrations(); len(regs) == 1 && regs[0] != nd.reg {
			return regs[0]
		}
		select {
		case <-w.Changed():
		case <-deadline:
			t.Fatal("the Node did not register at the relay")
		}
	}
}

// send gives the relay raw listing bytes, framed or not, and returns its
// answer.
func (nd *node) send(t *testing.T, raw []byte) (Status, error) {
	t.Helper()
	st, err := nd.net.OpenRelayService(t.Context(), nd.reg, keywire.DiscoveryService)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Reset(keywire.CodeCancel)
	if _, err := st.Write(raw); err != nil {
		return 0, err
	}
	_ = st.CloseWrite()
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	status, _, err := decodeResult(st)
	return status, err
}

func (nd *node) list(t *testing.T, l wireListing) Status {
	t.Helper()
	b, err := encodeListing(&l)
	if err != nil {
		t.Fatal(err)
	}
	s, err := nd.send(t, frame(b))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (nd *node) key() keywire.Key { return nd.kit.Identity.Keypair.Public }

// get asks the fixture's HTTP endpoints.
func (f *fixture) get(t *testing.T, path string, header ...string) (int, []byte, http.Header) {
	t.Helper()
	return f.do(t, http.MethodGet, path, nil, header...)
}

func (f *fixture) do(t *testing.T, method, path string, body []byte, header ...string) (int, []byte, http.Header) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, f.server.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Add(header[i], header[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b, res.Header
}

func (f *fixture) nearby(t *testing.T, header ...string) []jsonNode {
	t.Helper()
	code, b, _ := f.get(t, "/nearby", header...)
	if code != http.StatusOK {
		t.Fatalf("nearby: %d %s", code, b)
	}
	var out []jsonNode
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *fixture) reach(t *testing.T, typed string) (int, jsonNode) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"code": typed})
	code, b, _ := f.do(t, http.MethodPost, "/reach", body)
	var n jsonNode
	if code == http.StatusOK {
		if err := json.Unmarshal(b, &n); err != nil {
			t.Fatal(err)
		}
	}
	return code, n
}

// eventually waits for ok.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("never: %s", what)
		}
	}
}

// listed counts the sessions whose listing has nearby, without the HTTP
// endpoints and their rate limit.
func (f *fixture) listed() int {
	f.d.mu.Lock()
	defer f.d.mu.Unlock()
	n := 0
	for _, s := range f.d.sessions {
		if s.listing != nil && s.listing.nearby {
			n++
		}
	}
	return n
}

// holds names the session whose live code is code, "" for none.
func (f *fixture) holds(code string) string {
	n, ok := f.d.reach(code)
	if !ok {
		return ""
	}
	return n.Name
}
