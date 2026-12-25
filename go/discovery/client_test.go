package discovery

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	keywire "github.com/openvandra/keywire/go"
)

func TestClientAgainstARelay(t *testing.T) {
	f := newFixture(t, Options{})
	a := newNode(t, f, "Synthetic A")
	if s := a.list(t, wireListing{nearby: true, reach: "23456789", reachTTL: MaxReachTTL, info: []byte{1, 2, 3}}); s != StatusOK {
		t.Fatal(s)
	}
	var c Client
	near, err := c.Nearby(t.Context(), f.url)
	if err != nil || len(near) != 1 {
		t.Fatalf("nearby: %+v, %v", near, err)
	}
	if near[0].Key != a.key() || near[0].Name != "Synthetic A" || string(near[0].Info) != "\x01\x02\x03" {
		t.Fatalf("nearby: %+v", near[0])
	}
	n, ok, err := c.Reach(t.Context(), f.url, "2345-6789")
	if err != nil || !ok || n.Key != a.key() || n.Node != near[0].Node || n.Network != near[0].Network {
		t.Fatalf("reach: %+v %v %v", n, ok, err)
	}
	if _, ok, err := c.Reach(t.Context(), f.url, "ZZZZZZZZ"); ok || err != nil {
		t.Fatalf("an unknown code: %v %v", ok, err)
	}
}

func TestClientSendsNoInvalidCode(t *testing.T) {
	var asked atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Add(1) }))
	defer s.Close()
	var c Client
	if _, ok, err := c.Reach(t.Context(), wsURL(s), "not a code"); ok || err != nil || asked.Load() != 0 {
		t.Fatalf("%v %v, asked %d", ok, err, asked.Load())
	}
	if _, _, err := c.Reach(t.Context(), "http://relay.example/", "23456789"); err == nil {
		t.Fatal("took an http relay URL")
	}
	if _, err := c.Nearby(t.Context(), "ws://relay.example/"+strings.Repeat("a", 200)); err == nil {
		t.Fatal("took a relay URL past its bound")
	}
}

func wsURL(s *httptest.Server) string { return "ws" + strings.TrimPrefix(s.URL, "http") + "/" }

// answering serves body with status for every request.
func answering(t *testing.T, status int, body string) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return wsURL(s)
}

const goodNode = `{"network":"` + "abababababababababababababababababababababababababababababababab" + `","node":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","key":"` + "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef" + `","name":"Desk","networkName":"","info":"AQID"}`

func TestClientStatuses(t *testing.T) {
	var c Client
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		if _, err := c.Nearby(t.Context(), answering(t, status, "")); !errors.Is(err, keywire.ErrBusy) {
			t.Fatalf("%d: %v", status, err)
		}
	}
	if _, err := c.Nearby(t.Context(), answering(t, http.StatusNotFound, "")); err == nil {
		t.Fatal("404 nearby taken as a list")
	}
	if _, ok, err := c.Reach(t.Context(), answering(t, http.StatusNotFound, ""), "23456789"); ok || err != nil {
		t.Fatalf("404 reach: %v %v", ok, err)
	}
	if _, err := c.Nearby(t.Context(), answering(t, http.StatusTeapot, "")); err == nil || errors.Is(err, keywire.ErrBusy) {
		t.Fatalf("418: %v", err)
	}
	redirect := httptest.NewServer(http.RedirectHandler("http://elsewhere.example/nearby", http.StatusFound))
	defer redirect.Close()
	if _, err := c.Nearby(t.Context(), wsURL(redirect)); err == nil {
		t.Fatal("followed a redirect")
	}
	n, ok, err := c.Reach(t.Context(), answering(t, 200, goodNode), "23456789")
	if err != nil || !ok || n.Name != "Desk" || n.Node[0] != 0xcd {
		t.Fatalf("a good node: %+v %v %v", n, ok, err)
	}
}

func TestClientRefusesMalformedAnswers(t *testing.T) {
	swap := func(from, to string) string { return strings.Replace(goodNode, from, to, 1) }
	nodes := map[string]string{
		"not an object":    `[]`,
		"extra key":        strings.TrimSuffix(goodNode, "}") + `,"x":""}`,
		"missing key":      `{"network":"ab","node":"","key":"","name":"","networkName":""}`,
		"number name":      swap(`"name":"Desk"`, `"name":1`),
		"upper hex":        swap(`cdcdcdcd`, `CDCDCDCD`),
		"short id":         swap(`"node":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"`, `"node":"cdcd"`),
		"bad name":         swap(`"name":"Desk"`, `"name":" Desk"`),
		"padded info":      swap(`"info":"AQID"`, `"info":"AQ=="`),
		"non-canonical":    swap(`"info":"AQID"`, `"info":"AQJ"`),
		"info past 64":     swap(`"info":"AQID"`, `"info":"`+strings.Repeat("A", 88)+`"`),
		"not json":         `{`,
		"bad utf-8":        swap(`"name":"Desk"`, "\"name\":\"\xff\""),
		"standard base64":  swap(`"info":"AQID"`, `"info":"+/8"`),
		"null":             `null`,
		"trailing garbage": goodNode + `x`,
	}
	var c Client
	for name, body := range nodes {
		if _, _, err := c.Reach(t.Context(), answering(t, 200, body), "23456789"); err == nil {
			t.Errorf("reach took %s", name)
		}
	}
	list := func(n int) string { return "[" + strings.TrimSuffix(strings.Repeat(goodNode+",", n), ",") + "]" }
	if got, err := c.Nearby(t.Context(), answering(t, 200, list(maxNearby))); err != nil || len(got) != maxNearby {
		t.Fatalf("16 Nodes: %d %v", len(got), err)
	}
	for name, body := range map[string]string{
		"17 Nodes":   list(maxNearby + 1),
		"object":     goodNode,
		"null":       `null`,
		"too large":  "[" + strings.Repeat(" ", maxAnswer) + "]",
		"a bad node": "[" + swap(`cdcdcdcd`, `zzzzzzzz`) + "]",
	} {
		if _, err := c.Nearby(t.Context(), answering(t, 200, body)); !errors.Is(err, ErrAnswer) {
			t.Errorf("nearby %s: %v", name, err)
		}
	}
}

// The largest answer a Go relay writes, the vector TypeScript reads too,
// is one the client takes.
func TestClientTakesTheLargestAnswer(t *testing.T) {
	b, err := os.ReadFile("../../testdata/vectors/discovery/answers.json")
	if err != nil {
		t.Fatal(err)
	}
	var v answerVector
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	var c Client
	got, err := c.Nearby(t.Context(), answering(t, 200, v.Answer))
	if err != nil || len(got) != maxNearby {
		t.Fatalf("%d Nodes, %v", len(got), err)
	}
}

// The info vectors, which the TypeScript client reads too: CR and LF,
// which a strict base64 decoder skips, are refused like any other
// character outside the alphabet.
func TestClientInfoVectors(t *testing.T) {
	b, err := os.ReadFile("../../testdata/vectors/discovery/info.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Valid []struct {
			Info string `json:"info"`
			Hex  string `json:"hex"`
		} `json:"valid"`
		Invalid []string `json:"invalid"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	with := func(info string) []byte {
		quoted, _ := json.Marshal(info)
		return []byte(strings.Replace(goodNode, `"info":"AQID"`, `"info":`+string(quoted), 1))
	}
	for _, c := range v.Valid {
		n, err := parseNode(with(c.Info))
		if err != nil || hex.EncodeToString(n.Info) != c.Hex {
			t.Errorf("%q: %x, %v", c.Info, n.Info, err)
		}
	}
	for _, info := range v.Invalid {
		if _, err := parseNode(with(info)); !errors.Is(err, ErrAnswer) {
			t.Errorf("%q taken", info)
		}
	}
}
