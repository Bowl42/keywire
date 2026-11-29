package discovery

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

type bodyVectors struct {
	Valid []struct {
		Hex  string `json:"hex"`
		Code string `json:"code"`
	} `json:"valid"`
	Invalid []struct {
		Hex string `json:"hex"`
		Why string `json:"why"`
	} `json:"invalid"`
}

func TestReachBodyVectors(t *testing.T) {
	b, err := os.ReadFile("../../testdata/vectors/discovery/reach-bodies.json")
	if err != nil {
		t.Fatal(err)
	}
	var v bodyVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Valid {
		body, _ := hex.DecodeString(c.Hex)
		if got, ok := reachBody(body); !ok || got != c.Code {
			t.Errorf("%q: %q %v", body, got, ok)
		}
	}
	for _, c := range v.Invalid {
		body, _ := hex.DecodeString(c.Hex)
		if got, ok := reachBody(body); ok {
			t.Errorf("%s (%q) read as %q", c.Why, body, got)
		}
	}
}

func TestEndpointsAnswerAndCORS(t *testing.T) {
	f := newFixture(t, Options{Origins: []string{"https://app.example"}})
	code, _, h := f.get(t, "/nearby", "Origin", "https://app.example")
	if code != 200 || h.Get("Access-Control-Allow-Origin") != "https://app.example" || h.Get("Vary") != "Origin" || h.Get("Content-Type") != "application/json" || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("listed origin: %d %v", code, h)
	}
	for _, origin := range []string{"https://other.example", "https://app.example/", "HTTPS://APP.EXAMPLE", "null"} {
		if _, _, h := f.get(t, "/nearby", "Origin", origin); h.Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("origin %q given CORS", origin)
		}
	}
	code, _, h = f.do(t, http.MethodOptions, "/reach", nil, "Origin", "https://app.example")
	if code != 204 || h.Get("Access-Control-Allow-Methods") != "POST" || h.Get("Access-Control-Allow-Headers") != "Content-Type" || h.Get("Access-Control-Allow-Origin") != "https://app.example" {
		t.Fatalf("preflight: %d %v", code, h)
	}
	if code, _, h := f.do(t, http.MethodOptions, "/nearby", nil); code != 204 || h.Get("Access-Control-Allow-Methods") != "GET" {
		t.Fatalf("nearby preflight: %d %v", code, h)
	}
	if code, _, _ := f.do(t, http.MethodPost, "/nearby", nil); code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /nearby: %d", code)
	}
	if code, _, _ := f.get(t, "/reach"); code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /reach: %d", code)
	}
	if code, _, _ := f.do(t, http.MethodPost, "/reach", []byte(`{"code":1}`)); code != 400 {
		t.Fatalf("a bad body: %d", code)
	}
	if code, _ := f.reach(t, "not a code"); code != 404 {
		t.Fatalf("not a code: %d", code)
	}
	if code, _ := f.reach(t, "ABCD2345"); code != 404 {
		t.Fatalf("an unknown code: %d", code)
	}
}

// Reach tries and nearby requests are counted per address in fixed
// windows, before any body is read; the table holds 4096 addresses.
func TestRateLimits(t *testing.T) {
	f := newFixture(t, Options{})
	for i := range defaultLimits.ReachPerMinute {
		if code, _ := f.reach(t, "ABCD2345"); code != 404 {
			t.Fatalf("try %d: %d", i+1, code)
		}
	}
	// The eleventh is refused before its body is read.
	body := &watchedBody{}
	req := httptest.NewRequest(http.MethodPost, "/reach", body)
	req.RemoteAddr = "127.0.0.1:1"
	w := httptest.NewRecorder()
	f.d.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests || body.read {
		t.Fatalf("an eleventh try: %d, body read %v", w.Code, body.read)
	}
	for i := range defaultLimits.NearbyPerMinute {
		if code, _, _ := f.get(t, "/nearby"); code != 200 {
			t.Fatalf("nearby %d: %d", i+1, code)
		}
	}
	if code, _, _ := f.get(t, "/nearby"); code != http.StatusTooManyRequests {
		t.Fatalf("a 31st nearby: %d", code)
	}
	f.clock.add(time.Minute)
	if code, _, _ := f.get(t, "/nearby"); code != 200 {
		t.Fatalf("the next window: %d", code)
	}
	if code, _ := f.reach(t, "ABCD2345"); code != 404 {
		t.Fatalf("a try in the next window: %d", code)
	}
	f.d.mu.Lock()
	for i := range defaultLimits.Addresses - 1 {
		f.d.counts[netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})] = &counts{}
	}
	f.d.mu.Unlock()
	if code, _, _ := f.get(t, "/nearby"); code != 200 {
		t.Fatalf("a known address with the table full: %d", code)
	}
	if f.d.count(netip.MustParseAddr("192.0.2.1"), false, f.clock.now()) {
		t.Fatal("a new address counted with the table full")
	}
}

type watchedBody struct{ read bool }

func (b *watchedBody) Read(p []byte) (int, error) {
	b.read = true
	return 0, io.EOF
}

// A 65th request at once is refused.
func TestConcurrentRequestsBounded(t *testing.T) {
	f := newFixture(t, Options{})
	for range defaultLimits.Requests {
		f.d.slots <- struct{}{}
	}
	if code, _, _ := f.get(t, "/nearby"); code != http.StatusServiceUnavailable {
		t.Fatalf("a 65th request: %d", code)
	}
	<-f.d.slots
	if code, _, _ := f.get(t, "/nearby"); code != 200 {
		t.Fatalf("with a slot free: %d", code)
	}
}

// A body that does not arrive in time is cut.
func TestSlowBodyCut(t *testing.T) {
	f := newFixture(t, Options{})
	conn, err := net.Dial("tcp", strings.TrimPrefix(f.server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	start := time.Now()
	_, _ = fmt.Fprintf(conn, "POST /reach HTTP/1.1\r\nHost: relay\r\nContent-Length: 20\r\n\r\n{\"code\"")
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err == nil && res.StatusCode != http.StatusBadRequest {
		t.Fatalf("a slow body answered %d", res.StatusCode)
	}
	if took := time.Since(start); took > 4*defaultLimits.BodyTimeout+time.Second {
		t.Fatalf("a slow body held the request %v", took)
	}
}

// Behind a trusted proxy, a request without a valid header is refused
// before it is counted, and the Node's registration resolves its address
// the same way as lookups.
func TestTrustedProxyAddresses(t *testing.T) {
	client := "198.51.100.7"
	inject := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.Header.Get("X-Test-Skip") == "" && req.Header.Get("X-Client-IP") == "" {
				req.Header.Set("X-Client-IP", client)
			}
			req.Header.Del("X-Test-Skip")
			h.ServeHTTP(w, req)
		})
	}
	f := newFixture(t, Options{ClientIPHeader: "X-Client-IP", TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}}, inject)
	a := newNode(t, f, "Synthetic A")
	if s := a.list(t, wireListing{nearby: true}); s != StatusOK {
		t.Fatal(s)
	}
	if near := f.nearby(t); len(near) != 1 {
		t.Fatalf("the Node's own network: %+v", near)
	}
	if near := f.nearby(t, "X-Client-IP", "198.51.100.8"); len(near) != 0 {
		t.Fatalf("another address: %+v", near)
	}
	if code, _, _ := f.get(t, "/nearby", "X-Test-Skip", "1"); code != 400 {
		t.Fatalf("no header from a trusted proxy: %d", code)
	}
	if code, _, _ := f.get(t, "/nearby", "X-Client-IP", "198.51.100.7, 198.51.100.8"); code != 400 {
		t.Fatalf("a list: %d", code)
	}
	f.d.mu.Lock()
	counted := len(f.d.counts)
	f.d.mu.Unlock()
	if counted != 2 {
		t.Fatalf("%d addresses counted, refused requests among them", counted)
	}
	// A Node registering without an address is never listed.
	client = ""
	b := newNode(t, f, "Synthetic B")
	_ = b
	f.d.mu.Lock()
	for rs := range f.d.sessions {
		if rs.Name == "Synthetic B" && rs.From.IsValid() {
			t.Error("a registration without a header got an address")
		}
	}
	f.d.mu.Unlock()
}

// The operator's limits are Options: a Relay counts by its own, and New
// refuses one out of range.
func TestLimitsAreOptions(t *testing.T) {
	f := newFixture(t, Options{Limits: Limits{ReachPerMinute: 2, NearbyPerMinute: 1}})
	for range 2 {
		if code, _ := f.reach(t, "ABCD2345"); code != 404 {
			t.Fatalf("a try: %d", code)
		}
	}
	if code, _ := f.reach(t, "ABCD2345"); code != http.StatusTooManyRequests {
		t.Fatalf("a third try: %d", code)
	}
	if code, _, _ := f.get(t, "/nearby"); code != 200 {
		t.Fatalf("nearby: %d", code)
	}
	if code, _, _ := f.get(t, "/nearby"); code != http.StatusTooManyRequests {
		t.Fatalf("a second nearby: %d", code)
	}
	r, err := New(Options{Limits: Limits{Requests: 3}})
	if err != nil || cap(r.slots) != 3 {
		t.Fatalf("Requests: %v", err)
	}
	for _, l := range []Limits{
		{Requests: -1}, {Requests: 4097}, {ReachPerMinute: 1001}, {NearbyPerMinute: -1},
		{Addresses: 1<<20 + 1}, {ListingsPerMinute: 601},
		{BodyTimeout: time.Millisecond}, {WriteTimeout: 2 * time.Minute}, {ListingTimeout: -1},
	} {
		if _, err := New(Options{Limits: l}); err == nil {
			t.Errorf("%+v taken", l)
		}
	}
	if d := DefaultLimits(); d.Requests != 64 || d.Addresses != 4096 {
		t.Fatalf("defaults %+v", d)
	}
}

// Handler serves its paths under a prefix through http.StripPrefix.
func TestHandlerUnderAPrefix(t *testing.T) {
	r, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	h := http.StripPrefix("/discovery", r.Handler())
	req := httptest.NewRequest(http.MethodGet, "/discovery/nearby", nil)
	req.RemoteAddr = "192.0.2.7:1"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 || !strings.HasPrefix(w.Body.String(), "[") {
		t.Fatalf("%d %q", w.Code, w.Body.String())
	}
}
