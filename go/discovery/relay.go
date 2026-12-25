package discovery

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/textproto"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/urls"
)

const (
	// maxOrigins bounds Options.Origins.
	maxOrigins = 16
	// maxNearby bounds the Nodes one nearby answer lists.
	maxNearby = 16
)

// Options configure a Relay's discovery. Every field is checked by New.
type Options struct {
	// Domain is the signature namespace of discovery proofs.
	Domain keywire.Domain
	// Page is the optional pairing page, an http(s) URL of at most 128 bytes
	// in internal/urls' grammar. Its origin is allowed alongside Origins.
	Page string
	// Origins are the origins of the application's pages, at most 16, each
	// an http or https scheme://host[:port], at most 200 bytes. An answer
	// to a request whose Origin is one of them, byte for byte, lets that
	// page's scripts read it; others get no CORS header.
	Origins []string
	// ClientIPHeader names the header a trusted proxy gives the client's
	// address in; with TrustedProxies, at most 64, the addresses or
	// prefixes of those proxies. Both or neither.
	ClientIPHeader string
	TrustedProxies []netip.Prefix
	// SameNetwork is the rule for listing nearby; SameAddress by default.
	SameNetwork SameNetwork
	// Limits are the operator's bounds; a zero field takes its default.
	Limits Limits
}

// Limits bound what a Relay's discovery serves: the operator's policy,
// unlike the bounds of the wire (MaxInfo, MaxNameRecords, MaxReachTTL,
// the answer's size), which client and relay share. A zero field takes
// the default DefaultLimits gives; New refuses one out of its range.
type Limits struct {
	// Requests bounds the HTTP requests served at once, 1 to 4096; past
	// it, 503. Default 64.
	Requests int
	// ReachPerMinute and NearbyPerMinute bound one address's /reach and
	// /nearby requests in a window of a minute, 1 to 1000; past them,
	// 429. Defaults 10 and 30.
	ReachPerMinute  int
	NearbyPerMinute int
	// Addresses bounds the addresses a window counts, 1 to 1<<20; past
	// it, a new address gets 429. Default 4096.
	Addresses int
	// ListingsPerMinute bounds the listings one session gives a minute, 1
	// to 600; past it, BUSY. Default 6.
	ListingsPerMinute int
	// BodyTimeout bounds reading a /reach body, WriteTimeout writing an
	// answer, and ListingTimeout a listing exchange: 10 ms to 1 min each.
	// Defaults 5 s.
	BodyTimeout    time.Duration
	WriteTimeout   time.Duration
	ListingTimeout time.Duration
}

// defaultLimits are DefaultLimits'; tests shorten its timeouts.
var defaultLimits = Limits{
	Requests: 64, ReachPerMinute: 10, NearbyPerMinute: 30, Addresses: 4096, ListingsPerMinute: 6,
	BodyTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, ListingTimeout: 5 * time.Second,
}

// DefaultLimits are the limits a zero field takes.
func DefaultLimits() Limits { return defaultLimits }

func (l Limits) withDefaults() (Limits, error) {
	d := defaultLimits
	for _, f := range []struct {
		name     string
		v, d     *int
		min, max int
	}{
		{"Requests", &l.Requests, &d.Requests, 1, 4096},
		{"ReachPerMinute", &l.ReachPerMinute, &d.ReachPerMinute, 1, 1000},
		{"NearbyPerMinute", &l.NearbyPerMinute, &d.NearbyPerMinute, 1, 1000},
		{"Addresses", &l.Addresses, &d.Addresses, 1, 1 << 20},
		{"ListingsPerMinute", &l.ListingsPerMinute, &d.ListingsPerMinute, 1, 600},
	} {
		if *f.v == 0 {
			*f.v = *f.d
		}
		if *f.v < f.min || *f.v > f.max {
			return Limits{}, fmt.Errorf("discovery: Limits.%s is %d to %d", f.name, f.min, f.max)
		}
	}
	for _, f := range []struct {
		name string
		v, d *time.Duration
	}{
		{"BodyTimeout", &l.BodyTimeout, &d.BodyTimeout},
		{"WriteTimeout", &l.WriteTimeout, &d.WriteTimeout},
		{"ListingTimeout", &l.ListingTimeout, &d.ListingTimeout},
	} {
		if *f.v == 0 {
			*f.v = *f.d
		}
		if *f.v < minTimeout || *f.v > time.Minute {
			return Limits{}, fmt.Errorf("discovery: Limits.%s is %v to 1m", f.name, minTimeout)
		}
	}
	return l, nil
}

// Relay is the relay side of discovery: give it to the keywire.Relay as
// RelayConfig.Services[keywire.DiscoveryService], its ClientAddr as
// RelayConfig.ClientAddr, and mount its Handler.
type Relay struct {
	opts     Options
	slots    chan struct{}
	mu       sync.Mutex
	sessions map[*keywire.RelaySession]*session
	codes    map[string]*session
	window   time.Time
	counts   map[netip.Addr]*counts
	now      func() time.Time
	// answered, for tests, is told each answer to a listing.
	answered func(*keywire.RelaySession, Status)
}

type session struct {
	rs        *keywire.RelaySession
	listing   *held
	streaming bool
	// listings counts those served since since, a minute at most.
	listings int
	since    time.Time
}

// held is a listing in force.
type held struct {
	nearby      bool
	reach       string
	reachUntil  time.Time
	info        []byte
	networkName string
}

type counts struct{ reach, nearby int }

var _ keywire.RelayService = (*Relay)(nil)

// New makes a Relay of opts, checking every field.
func New(opts Options) (*Relay, error) {
	if len(opts.Origins) > maxOrigins {
		return nil, fmt.Errorf("discovery: at most %d origins", maxOrigins)
	}
	seen := map[string]bool{}
	for i, o := range opts.Origins {
		if !urls.Origin(o) || seen[o] {
			return nil, fmt.Errorf("discovery: origin %d is not an http or https scheme://host[:port] of at most %d bytes, given once", i, urls.MaxOrigin)
		}
		seen[o] = true
	}
	opts.Origins = append([]string(nil), opts.Origins...)
	if opts.Page != "" {
		if !urls.Page(opts.Page) {
			return nil, errors.New("discovery: Page must be an http or https URL of at most 128 bytes")
		}
		scheme, rest, _ := strings.Cut(opts.Page, "://")
		host, _, _ := strings.Cut(rest, "/")
		origin := scheme + "://" + host
		if !seen[origin] {
			opts.Origins = append(opts.Origins, origin)
		}
	}
	if (opts.ClientIPHeader == "") != (len(opts.TrustedProxies) == 0) {
		return nil, errors.New("discovery: a client address header and trusted proxies go together")
	}
	if opts.ClientIPHeader != "" && (textproto.CanonicalMIMEHeaderKey(opts.ClientIPHeader) == "" || !token(opts.ClientIPHeader)) {
		return nil, errors.New("discovery: invalid client address header name")
	}
	if len(opts.TrustedProxies) > maxTrustedProxies {
		return nil, fmt.Errorf("discovery: at most %d trusted proxies", maxTrustedProxies)
	}
	proxies := make([]netip.Prefix, len(opts.TrustedProxies))
	for i, p := range opts.TrustedProxies {
		if !p.IsValid() || p.Addr().Zone() != "" {
			return nil, fmt.Errorf("discovery: trusted proxy %d is not an address or prefix", i)
		}
		a := normal(p.Addr())
		bits := p.Bits()
		if p.Addr().Is4In6() {
			bits -= 96
		}
		if bits < 0 {
			return nil, fmt.Errorf("discovery: trusted proxy %d is not an address or prefix", i)
		}
		proxies[i] = netip.PrefixFrom(a, bits).Masked()
	}
	opts.TrustedProxies = proxies
	if opts.SameNetwork > PrivateNetworks {
		return nil, errors.New("discovery: unknown same-network rule")
	}
	l, err := opts.Limits.withDefaults()
	if err != nil {
		return nil, err
	}
	opts.Limits = l
	return &Relay{opts: opts, slots: make(chan struct{}, l.Requests), sessions: map[*keywire.RelaySession]*session{}, codes: map[string]*session{}, counts: map[netip.Addr]*counts{}, now: time.Now}, nil
}

// token reports whether s is an HTTP header name.
func token(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c >= 0x7f || c == ':' || c == '(' || c == ')' || c == '<' || c == '>' || c == '@' || c == ',' || c == ';' || c == '\\' || c == '"' || c == '/' || c == '[' || c == ']' || c == '?' || c == '=' || c == '{' || c == '}' {
			return false
		}
	}
	return s != ""
}

// Registered is told of an owner session at the relay.
func (r *Relay) Registered(rs *keywire.RelaySession) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sessions[rs] = &session{rs: rs}
}

// Ended drops a session and its listing.
func (r *Relay) Ended(rs *keywire.RelaySession) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := r.sessions[rs]; s != nil {
		r.dropCodeLocked(s)
		delete(r.sessions, rs)
	}
}

func (r *Relay) dropCodeLocked(s *session) {
	if s.listing != nil && s.listing.reach != "" && r.codes[s.listing.reach] == s {
		delete(r.codes, s.listing.reach)
	}
}

// Serve takes one listing from a session's stream and answers it.
func (r *Relay) Serve(rs *keywire.RelaySession, st *keywire.Stream) {
	now := r.now()
	r.mu.Lock()
	s := r.sessions[rs]
	if s == nil {
		r.mu.Unlock()
		st.Reset(keywire.CodeCancel)
		return
	}
	if now.Sub(s.since) >= time.Minute {
		s.since, s.listings = now, 0
	}
	busy := s.streaming || s.listings >= r.opts.Limits.ListingsPerMinute
	if !busy {
		s.streaming = true
		s.listings++
	}
	r.mu.Unlock()
	if busy {
		r.answer(rs, st, StatusBusy)
		return
	}
	// The slot is free before the answer goes out: a Node that reads it
	// and lists again at once finds no stream still open.
	status, ok := r.take(rs, st, s, now)
	r.mu.Lock()
	s.streaming = false
	r.mu.Unlock()
	if !ok {
		st.Reset(keywire.CodeCancel)
		return
	}
	r.answer(rs, st, status)
}

// take reads one listing from st and puts it in force for s, giving the
// answer it is owed, or false if st is to be reset unanswered.
func (r *Relay) take(rs *keywire.RelaySession, st *keywire.Stream, s *session, now time.Time) (Status, bool) {
	_ = st.SetReadDeadline(time.Now().Add(r.opts.Limits.ListingTimeout))
	b, err := readFrame(st, maxListing)
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, errListing) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return StatusInvalid, true
		}
		return 0, false
	}
	l, err := decodeListing(b)
	if err != nil {
		return StatusInvalid, true
	}
	h := &held{nearby: l.nearby, reach: l.reach, info: l.info}
	if l.reach != "" {
		h.reachUntil = now.Add(l.reachTTL)
	}
	if len(l.nameRecords) != 0 {
		name, ok := verifyName(rs, l.nameRecords, now, r.opts.Domain)
		if !ok {
			return StatusInvalid, true
		}
		h.networkName = name
	}
	return r.apply(s, h, l.empty(), now), true
}

// apply puts h in force for s, whole or not at all.
func (r *Relay) apply(s *session, h *held, withdraw bool, now time.Time) Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sessions[s.rs] != s {
		return StatusInvalid
	}
	if h.reach != "" {
		if other := r.codes[h.reach]; other != nil && other != s && other.listing != nil && now.Before(other.listing.reachUntil) {
			return StatusCollision
		}
	}
	r.dropCodeLocked(s)
	if withdraw {
		s.listing = nil
		return StatusOK
	}
	s.listing = h
	if h.reach != "" {
		r.codes[h.reach] = s
	}
	return StatusOK
}

// verifyName checks that records, with the session's credentials, are
// taken whole by an empty roster of its Network, and tells the name they
// prove.
func verifyName(rs *keywire.RelaySession, records [][]byte, now time.Time, ds ...keywire.Domain) (string, bool) {
	state := roster.New([32]byte(rs.Network), ds...)
	result, err := state.Apply(append(rs.Credentials(), records...), now)
	if err != nil {
		return "", false
	}
	for _, res := range result.Results {
		if !res.Accepted {
			return "", false
		}
	}
	return state.NetworkName()
}

// answer writes one framed result and closes the stream.
func (r *Relay) answer(rs *keywire.RelaySession, st *keywire.Stream, s Status) {
	if r.answered != nil {
		r.answered(rs, s)
	}
	_ = st.SetWriteDeadline(time.Now().Add(r.opts.Limits.ListingTimeout))
	if _, err := st.Write(encodeResult(s, r.opts.Page)); err != nil {
		st.Reset(keywire.CodeCancel)
		return
	}
	_ = st.Close()
}

// Node is a Node a lookup finds: what a browser needs to knock on it.
type Node struct {
	Network keywire.NetworkID
	Node    keywire.NodeID
	Key     keywire.Key
	Name    string
	// NetworkName is the name its listing proved; "" for none.
	NetworkName string
	// Info is its listing's, the application's.
	Info []byte
}

func nodeOf(s *session) Node {
	return Node{Network: s.rs.Network, Node: s.rs.Node, Key: s.rs.Key, Name: s.rs.Name, NetworkName: s.listing.networkName, Info: append([]byte(nil), s.listing.info...)}
}

// nearby lists the Nodes whose listing has nearby, registered from from's
// network, most recently registered first.
func (r *Relay) nearby(from netip.Addr) []Node {
	r.mu.Lock()
	var found []*session
	for _, s := range r.sessions {
		if s.listing != nil && s.listing.nearby && r.opts.SameNetwork.match(from, s.rs.From) {
			found = append(found, s)
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].rs.Since.After(found[j].rs.Since) })
	if len(found) > maxNearby {
		found = found[:maxNearby]
	}
	out := make([]Node, len(found))
	for i, s := range found {
		out[i] = nodeOf(s)
	}
	r.mu.Unlock()
	return out
}

// reach finds the Node whose code is code and live now, read under the
// listing lock after the request's body.
func (r *Relay) reach(code string) (Node, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	s := r.codes[code]
	if s == nil || s.listing == nil || s.listing.reach != code {
		return Node{}, false
	}
	if !now.Before(s.listing.reachUntil) {
		delete(r.codes, code)
		return Node{}, false
	}
	return nodeOf(s), true
}
