package discovery

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/openvandra/keywire/go/dialpolicy"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	keywire "github.com/openvandra/keywire/go"
)

// ErrAnswer reports a relay answer that is not one a relay writes: too
// large, not JSON of the expected shape, or a field out of its bounds.
var ErrAnswer = errors.New("discovery: malformed relay answer")

// clientTimeout bounds a Client's request when it has no http.Client of
// its own.
const clientTimeout = 10 * time.Second

// Client asks a relay's discovery endpoints, as a browser does with the
// TypeScript keywire/discovery. Neither answer admits anything: the knock
// that follows proves the Node's key, and the person at the Node lets the
// device in.
type Client struct {
	// HTTP makes the requests; nil is a client whose requests take at most
	// 10 s. Redirects are refused either way.
	HTTP *http.Client
}

// Nearby lists the Nodes the relay at relay (its ws or wss URL) has
// registered from this device's network: at most 16. A relay that
// answers 429 or 503 is keywire.ErrBusy.
func (c *Client) Nearby(ctx context.Context, relay string) ([]Node, error) {
	b, found, err := c.ask(ctx, relay, "/nearby", http.MethodGet, nil)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, errors.New("discovery: the relay does not list nearby Nodes")
	}
	var raw []json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil || raw == nil || len(raw) > maxNearby {
		return nil, ErrAnswer
	}
	out := make([]Node, len(raw))
	for i, r := range raw {
		if out[i], err = parseNode(r); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Reach finds the Node whose live reach code typed is, at the relay at
// relay. typed is read as NormalizeReach reads it; what is not then a code
// is not sent, and is not found, as an unknown code is.
func (c *Client) Reach(ctx context.Context, relay, typed string) (Node, bool, error) {
	code := NormalizeReach(typed)
	if code == "" {
		if _, err := twin(relay, "/reach"); err != nil {
			return Node{}, false, err
		}
		return Node{}, false, nil
	}
	b, found, err := c.ask(ctx, relay, "/reach", http.MethodPost, []byte(`{"code":"`+code+`"}`))
	if err != nil || !found {
		return Node{}, false, err
	}
	n, err := parseNode(b)
	if err != nil {
		return Node{}, false, err
	}
	return n, true, nil
}

// twin is the http or https URL of path at the relay's host.
func twin(relay, path string) (string, error) {
	if !keywire.ValidEndpoint(relay) {
		return "", errors.New("discovery: not a ws or wss relay URL keywire takes")
	}
	u, err := url.Parse(relay)
	if err != nil {
		return "", errors.New("discovery: not a ws or wss relay URL keywire takes")
	}
	scheme := "http"
	if u.Scheme == "wss" {
		scheme = "https"
	}
	return scheme + "://" + u.Host + path, nil
}

// ask makes one request and reads its answer, at most maxAnswer bytes;
// found is false for 404.
func (c *Client) ask(ctx context.Context, relay, path, method string, body []byte) ([]byte, bool, error) {
	target, err := twin(relay, path)
	if err != nil {
		return nil, false, err
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return nil, false, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := http.Client{Timeout: clientTimeout}
	if c.HTTP != nil {
		hc = *c.HTTP
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("discovery: the relay redirected")
	}
	client, cleanup, err := dialpolicy.HTTPClient(ctx, &hc)
	if err != nil {
		return nil, false, err
	}
	defer cleanup()
	res, err := client.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = res.Body.Close() }()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, false, nil
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return nil, false, fmt.Errorf("%w: the relay answered %d", keywire.ErrBusy, res.StatusCode)
	default:
		return nil, false, fmt.Errorf("discovery: the relay answered %d", res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, int64(maxAnswer)+1))
	if err != nil {
		return nil, false, err
	}
	if len(b) > maxAnswer || !utf8.Valid(b) {
		return nil, false, ErrAnswer
	}
	return b, true, nil
}

// b64url is unpadded base64url's alphabet.
const b64url = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

var nodeKeys = []string{"info", "key", "name", "network", "networkName", "node"}

// parseNode checks one Node of an answer strictly: exactly its six keys,
// each a string; lowercase hex ids of their sizes; names a roster takes,
// or "" ; info in canonical unpadded base64url of at most MaxInfo bytes.
func parseNode(b []byte) (Node, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil || len(fields) != len(nodeKeys) {
		return Node{}, ErrAnswer
	}
	s := make(map[string]string, len(fields))
	for _, k := range nodeKeys {
		raw, ok := fields[k]
		if !ok {
			return Node{}, ErrAnswer
		}
		var v string
		if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &v) != nil {
			return Node{}, ErrAnswer
		}
		s[k] = v
	}
	var n Node
	if !lowerHex(s["network"], n.Network[:]) || !lowerHex(s["node"], n.Node[:]) || !lowerHex(s["key"], n.Key[:]) {
		return Node{}, ErrAnswer
	}
	for _, name := range []string{s["name"], s["networkName"]} {
		if name != "" && !keywire.ValidName(name) {
			return Node{}, ErrAnswer
		}
	}
	n.Name, n.NetworkName = s["name"], s["networkName"]
	info := s["info"]
	// Strict decoding still skips CR and LF: only the alphabet is taken.
	if len(info) > base64.RawURLEncoding.EncodedLen(MaxInfo) || strings.ContainsFunc(info, func(c rune) bool { return !strings.ContainsRune(b64url, c) }) {
		return Node{}, ErrAnswer
	}
	d, err := base64.RawURLEncoding.Strict().DecodeString(info)
	if err != nil || len(d) > MaxInfo {
		return Node{}, ErrAnswer
	}
	n.Info = d
	return n, nil
}

// lowerHex decodes s, exactly 2*len(dst) lowercase hex digits, into dst.
func lowerHex(s string, dst []byte) bool {
	if len(s) != 2*len(dst) || slices.ContainsFunc([]byte(s), func(c byte) bool { return (c < '0' || c > '9') && (c < 'a' || c > 'f') }) {
		return false
	}
	_, err := hex.Decode(dst, []byte(s))
	return err == nil
}
