package discovery

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"time"
	"unicode/utf8"
)

const (
	// maxReachBody bounds a /reach body, in bytes.
	maxReachBody = 256
	// maxNodeJSON bounds one Node as the endpoints write it: its keys and
	// hex ids, two names of 64 bytes each written in at most 128 (a '"' or
	// '\\' escaped to two bytes, U+2028 and U+2029 to six for three), and
	// 86 characters of info; maxAnswer bounds an answer of maxNearby.
	maxNodeJSON = len(`{"network":"","node":"","key":"","name":"","networkName":"","info":""}`) + 64 + 32 + 64 + 2*128 + 86
	maxAnswer   = 2 + maxNearby*(maxNodeJSON+1) - 1
)

// minTimeout bounds Limits' and PublisherOptions' timeouts from below.
const minTimeout = 10 * time.Millisecond

// Handler serves GET /nearby and POST /reach, and their OPTIONS, for the
// application's pages; mount it before the relay on the application's
// mux. It matches the request's path as it reaches it, /nearby or
// /reach: to serve them under a prefix, wrap it in http.StripPrefix. It
// serves no page.
func (r *Relay) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/nearby":
			r.serve(w, req, http.MethodGet)
		case "/reach":
			r.serve(w, req, http.MethodPost)
		default:
			http.NotFound(w, req)
		}
	})
}

// jsonNode is a Node as the endpoints answer it.
type jsonNode struct {
	Network     string `json:"network"`
	Node        string `json:"node"`
	Key         string `json:"key"`
	Name        string `json:"name"`
	NetworkName string `json:"networkName"`
	Info        string `json:"info"`
}

func toJSON(n Node) jsonNode {
	return jsonNode{Network: hex.EncodeToString(n.Network[:]), Node: hex.EncodeToString(n.Node[:]), Key: hex.EncodeToString(n.Key[:]), Name: n.Name, NetworkName: n.NetworkName, Info: base64.RawURLEncoding.EncodeToString(n.Info)}
}

// serve answers one request in the spec's order: the client address, a
// slot, the rate limit, and only then the body and the lookup.
func (r *Relay) serve(w http.ResponseWriter, req *http.Request, method string) {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(r.opts.Limits.WriteTimeout))
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	if origin := req.Header.Values("Origin"); len(origin) == 1 && slices.Contains(r.opts.Origins, origin[0]) {
		h.Set("Access-Control-Allow-Origin", origin[0])
		h.Set("Vary", "Origin")
	}
	from, err := r.clientAddr(req)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	default:
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	switch req.Method {
	case http.MethodOptions:
		h.Set("Access-Control-Allow-Methods", method)
		h.Set("Access-Control-Allow-Headers", "Content-Type")
		w.WriteHeader(http.StatusNoContent)
		return
	case method:
	default:
		h.Set("Allow", method+", OPTIONS")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !r.count(from, method == http.MethodPost, r.now()) {
		http.Error(w, "busy", http.StatusTooManyRequests)
		return
	}
	if method == http.MethodGet {
		list := r.nearby(from)
		out := make([]jsonNode, len(list))
		for i, n := range list {
			out[i] = toJSON(n)
		}
		writeJSON(w, out)
		return
	}
	_ = rc.SetReadDeadline(time.Now().Add(r.opts.Limits.BodyTimeout))
	_ = rc.SetWriteDeadline(time.Now().Add(r.opts.Limits.BodyTimeout + r.opts.Limits.WriteTimeout))
	body, err := readBody(req.Body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	typed, ok := reachBody(body)
	if !ok {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	code := NormalizeReach(typed)
	n, found := r.reach(code)
	if code == "" || !found {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	writeJSON(w, toJSON(n))
}

// count counts a request from from in the current window, emptying the
// table as each window starts; false if from is over its limit or the
// table full.
func (r *Relay) count(from netip.Addr, reach bool, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now.Sub(r.window) >= time.Minute || now.Before(r.window) {
		r.window = now
		clear(r.counts)
	}
	c := r.counts[from]
	if c == nil {
		if len(r.counts) >= r.opts.Limits.Addresses {
			return false
		}
		c = &counts{}
		r.counts[from] = c
	}
	if reach {
		if c.reach >= r.opts.Limits.ReachPerMinute {
			return false
		}
		c.reach++
	} else {
		if c.nearby >= r.opts.Limits.NearbyPerMinute {
			return false
		}
		c.nearby++
	}
	return true
}

var errBody = errors.New("discovery: bad body")

// readBody reads at most maxReachBody bytes, refusing more.
func readBody(body io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(body, maxReachBody+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxReachBody {
		return nil, errBody
	}
	return b, nil
}

// writeJSON writes v without HTML escaping, which would grow each '<',
// '>' and '&' of a name to six bytes: an answer stays within maxAnswer.
func writeJSON(w http.ResponseWriter, v any) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(bytes.TrimSuffix(b.Bytes(), []byte("\n")))
}

// reachBody reads the one form a /reach body takes: a JSON object with the
// single key "code", a string without escapes or control characters, and
// JSON white space alone around tokens; valid UTF-8 without a byte order
// mark.
func reachBody(b []byte) (string, bool) {
	if len(b) > maxReachBody || !utf8.Valid(b) {
		return "", false
	}
	i := 0
	ws := func() {
		for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
			i++
		}
	}
	lit := func(s string) bool {
		if len(b)-i < len(s) || string(b[i:i+len(s)]) != s {
			return false
		}
		i += len(s)
		return true
	}
	str := func() (string, bool) {
		if i >= len(b) || b[i] != '"' {
			return "", false
		}
		start := i + 1
		for j := start; j < len(b); j++ {
			switch c := b[j]; {
			case c == '"':
				i = j + 1
				return string(b[start:j]), true
			case c == '\\' || c < 0x20 || c == 0x7f:
				return "", false
			}
		}
		return "", false
	}
	ws()
	if !lit("{") {
		return "", false
	}
	ws()
	if key, ok := str(); !ok || key != "code" {
		return "", false
	}
	ws()
	if !lit(":") {
		return "", false
	}
	ws()
	code, ok := str()
	if !ok {
		return "", false
	}
	ws()
	if !lit("}") {
		return "", false
	}
	ws()
	return code, i == len(b)
}
