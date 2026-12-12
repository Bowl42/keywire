// Package keywire gives devices of one Network authenticated, encrypted,
// multiplexed connections to each other.
package keywire

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Bowl42/keywire/go/dialpolicy"
	"github.com/Bowl42/keywire/go/internal/mux"
	"github.com/Bowl42/keywire/go/internal/urls"
	"github.com/Bowl42/keywire/go/internal/wspath"
	"github.com/Bowl42/keywire/go/observe"
)

// Limits bound a Network's work. A zero field takes its default, which
// DefaultLimits gives and each field's comment states; a negative one is
// refused by New, as are the combinations noted below.
type Limits struct {
	// PendingHandshakes bounds the handshakes in progress that are not yet
	// known to be a guest's, including pairings waiting for Approve; past
	// it ServeHTTP answers 503. Default 64.
	PendingHandshakes int
	// GuestHandshakes bounds guest handshakes in progress, apart from
	// PendingHandshakes once their pattern is read. Default 16.
	GuestHandshakes int
	// GuestConns bounds the guests connected at once, and the invites
	// being redeemed at once. Default 64.
	GuestConns int
	// GuestConnsPerNetwork bounds the guests connected at once from one
	// guest Network, from one anonymous key holding a share, or from all
	// anonymous keys come only to redeem an invite together. Default 8.
	GuestConnsPerNetwork int
	// AcceptQueue bounds the streams peers opened that AcceptStream has not
	// taken, all peers together; past it, a stream is refused. Default 256.
	AcceptQueue int
	// HandshakeTimeout bounds each handshake, and each dial, from opening
	// the path to the end of the Noise exchange. Default 10 s.
	HandshakeTimeout time.Duration
	// PairTimeout bounds how long a pairing waits for its answer, as a
	// person at the Node compares the codes. Default 2 min.
	PairTimeout time.Duration
	// PairIdle ends that wait once the dialer has been silent this long; a
	// dialer sends keepalives three times as often. Default 15 s; it must
	// be shorter than PairTimeout.
	PairIdle time.Duration
	// MaxStreams bounds the open streams of each connection. Default 256.
	MaxStreams int
	// AcceptBacklog bounds, for each peer, the streams it opened that
	// AcceptStream has not taken, and for each connection, the streams
	// still to name their service. Default 32.
	AcceptBacklog int
	// ExtensionStreams bounds, for each connection, the extension streams
	// the peer opened that Extension.Serve is handling, all extensions
	// together, and on a guest's connection to a Node, those the Node
	// opened that Conn.AcceptExtensionStream has not taken; past it, a
	// stream is refused. Default 64.
	ExtensionStreams int
	// PeerConns bounds the connections to one device key; past it the
	// oldest is closed. A key may run as several processes, such as
	// browser tabs, each with a connection of its own. Default 8.
	PeerConns int
	// KeepAlive is how often an idle connection is pinged. Default 15 s;
	// it must be shorter than IdleTimeout.
	KeepAlive time.Duration
	// IdleTimeout closes a connection whose peer has sent nothing for this
	// long. Default 45 s.
	IdleTimeout time.Duration
	// KeptIdleTimeout takes IdleTimeout's place for a connection carrying
	// a stream whose loss matters: an application or extension stream, or
	// one carrying a whole connection. Silent past IdleTimeout, such a
	// connection takes no new stream, which go another path, and is kept
	// for those it carries until this long has passed without a record
	// from the peer; only the transport failing ends it sooner. Default
	// 60 min; it must not be shorter than IdleTimeout.
	KeptIdleTimeout time.Duration
	// StallTimeout closes a connection whose peer stops consuming while we
	// have data for it, bounding how long its buffers stay full. Default
	// 30 s.
	StallTimeout time.Duration
	// RelayPairings bounds the pairings and knocks each relay brings to
	// this Node at once; a relay's further ones are reset. Default 4.
	RelayPairings int
	// MaxGuestNetworks bounds the guest Networks a Node tracks the
	// revocations of (spec/guest.md): while that many are, a guest of
	// another Network with a share is refused. Default 64, at most
	// MaxGuestNetworks (1<<20).
	MaxGuestNetworks int
	// CompressionMemory bounds, for each connection, the bytes this
	// device's compressed streams hold (spec/compression.md). Sending:
	// about 190 KiB for each with an encoder, 32 KiB for each whose
	// encoder went to another stream, which takes it back as it writes
	// again at no cost in ratio, and about 193 KiB for each gathering a
	// burst (384 KiB more for the one making two blocks at once); what has
	// no room is encoded with less. Receiving: 32 KiB for each that has
	// decoded a block, and about 130 KiB more while one decodes a block
	// and its data is not all read; a stream with no room even once other
	// streams give up their encoders is reset with code 1, its reads
	// failing with ErrCompressionMemory. Encoders go to the streams that
	// wrote last. It is a bound per connection: a bound for the whole
	// device, across connections, is the application's, which may lower
	// this one. Default 4 MiB, enough for about 20 streams writing at once.
	CompressionMemory int
	// CompressionIdle is how long a compressing stream keeps its encoder
	// without writing; it then keeps only its 32 KiB context, and takes an
	// encoder up again from it, at no cost in ratio, as it next writes.
	// Default 1 s.
	CompressionIdle time.Duration
	// StreamWindow and ConnWindow are how many bytes a peer may send ahead
	// of what we have read, per stream and per connection: the most each
	// connection buffers for us, and over a path with round trip RTT, a
	// stream's throughput is at most StreamWindow/RTT. They range from 1
	// MiB and 4 MiB, the defaults, to 16 MiB and 64 MiB.
	StreamWindow, ConnWindow int
}

// maxSTUN bounds Config.STUN.
const maxSTUN = 8

// normalize gives each zero field its default and refuses negative ones,
// and timings that cannot work: keepalives no more often than the idle
// timeout, a kept idle timeout shorter than it, or a pairing idle no
// shorter than its whole wait.
func (l *Limits) normalize() error {
	d := DefaultLimits()
	ints := []struct{ v, d *int }{
		{&l.PendingHandshakes, &d.PendingHandshakes}, {&l.GuestHandshakes, &d.GuestHandshakes},
		{&l.GuestConns, &d.GuestConns}, {&l.GuestConnsPerNetwork, &d.GuestConnsPerNetwork},
		{&l.AcceptQueue, &d.AcceptQueue}, {&l.MaxStreams, &d.MaxStreams}, {&l.AcceptBacklog, &d.AcceptBacklog},
		{&l.RelayPairings, &d.RelayPairings}, {&l.StreamWindow, &d.StreamWindow}, {&l.ConnWindow, &d.ConnWindow},
		{&l.PeerConns, &d.PeerConns}, {&l.ExtensionStreams, &d.ExtensionStreams},
		{&l.MaxGuestNetworks, &d.MaxGuestNetworks}, {&l.CompressionMemory, &d.CompressionMemory},
	}
	for _, f := range ints {
		if *f.v < 0 {
			return errors.New("keywire: limits must not be negative")
		}
		if *f.v == 0 {
			*f.v = *f.d
		}
	}
	durations := []struct{ v, d *time.Duration }{
		{&l.HandshakeTimeout, &d.HandshakeTimeout}, {&l.PairTimeout, &d.PairTimeout}, {&l.PairIdle, &d.PairIdle},
		{&l.KeepAlive, &d.KeepAlive}, {&l.IdleTimeout, &d.IdleTimeout}, {&l.KeptIdleTimeout, &d.KeptIdleTimeout}, {&l.StallTimeout, &d.StallTimeout},
		{&l.CompressionIdle, &d.CompressionIdle},
	}
	for _, f := range durations {
		if *f.v < 0 {
			return errors.New("keywire: limits must not be negative")
		}
		if *f.v == 0 {
			*f.v = *f.d
		}
	}
	if l.StreamWindow < mux.StreamWindow || l.StreamWindow > mux.MaxStreamWindow ||
		l.ConnWindow < mux.ConnWindow || l.ConnWindow > mux.MaxConnWindow {
		return errors.New("keywire: StreamWindow must be from 1 MiB to 16 MiB, and ConnWindow from 4 MiB to 64 MiB")
	}
	if l.MaxGuestNetworks > MaxGuestNetworks {
		return errors.New("keywire: MaxGuestNetworks must be at most 1<<20")
	}
	if l.KeepAlive >= l.IdleTimeout || l.PairIdle >= l.PairTimeout {
		return errors.New("keywire: KeepAlive must be shorter than IdleTimeout, and PairIdle than PairTimeout")
	}
	if l.KeptIdleTimeout < l.IdleTimeout {
		return errors.New("keywire: KeptIdleTimeout must not be shorter than IdleTimeout")
	}
	return nil
}

// DefaultLimits returns the limits a zero Limits field takes.
func DefaultLimits() Limits {
	return Limits{
		PendingHandshakes:    64,
		GuestHandshakes:      16,
		GuestConns:           64,
		GuestConnsPerNetwork: 8,
		AcceptQueue:          256,
		HandshakeTimeout:     10 * time.Second,
		PairTimeout:          2 * time.Minute,
		PairIdle:             15 * time.Second,
		MaxStreams:           256,
		AcceptBacklog:        32,
		ExtensionStreams:     64,
		PeerConns:            8,
		KeepAlive:            15 * time.Second,
		IdleTimeout:          45 * time.Second,
		KeptIdleTimeout:      time.Hour,
		RelayPairings:        4,
		StreamWindow:         mux.StreamWindow,
		ConnWindow:           mux.ConnWindow,
		StallTimeout:         30 * time.Second,
		MaxGuestNetworks:     64,
		CompressionMemory:    4 << 20,
		CompressionIdle:      time.Second,
	}
}

// Config is what New makes a Network of. App, Network, Keypair and Roster
// are required; every other field is optional, and its zero value is the
// default its comment states.
type Config struct {
	// Transit opts into an explicitly pinned two-relay corridor.
	Transit *Corridor
	// Observer reports operations and events; nil disables observation.
	Observer observe.Observer

	// DialPolicy optionally checks resolved TCP destinations before connecting.
	// It also applies to background reconnects and composes with context policies.
	DialPolicy dialpolicy.Policy
	// App identifies the application, as ValidApp requires; devices of
	// different applications never connect. Required.
	App string
	// Domain selects the signature namespace; its zero value uses "keywire".
	Domain Domain
	// Network is the Network this device belongs to, the one Roster is
	// of. Required.
	Network NetworkID
	// Keypair is this device's static key: its identity in the Network.
	// Required; Public must be Private's public key.
	Keypair Keypair
	// Roster holds the Network's records: who is admitted, and where each
	// Node is reached. The Network applies what its peers sync to it.
	// Required.
	Roster *Roster
	// Signer is this device's signing key. An owner signs with it the
	// records Approve lets devices in with, and share and invite tokens; a
	// device pairing with PairRequest.SigningKey proves it holds the key.
	// Zero for a device that signs nothing.
	Signer Signer
	// Guests decides which guests a Node lets in and the invites they
	// redeem. Nil takes no guests. It needs GuestRosters, unless
	// AnonymousGuestsOnly.
	Guests Guests
	// GuestRosters keeps, for each guest Network the Node serves, the
	// revocations that Network's devices push to it, so that a device it
	// revoked, or whose owner it removed, is refused (spec/guest.md).
	// Required with Guests, unless AnonymousGuestsOnly; nodekit's
	// GuestRosterDir keeps them in files.
	GuestRosters GuestRosterStore
	// AnonymousGuestsOnly has a Node with Guests take anonymous guests
	// only: every device of another Network is refused at its handshake,
	// and no GuestRosters is needed.
	AnonymousGuestsOnly bool
	// OnGuestRosterError, if set, is told of each pushed batch refused,
	// with the code of the first check it failed; of each failure of
	// GuestRosters; and of each guest refused for MaxGuestNetworks
	// (code "full", ErrGuestNetworksFull). It runs on the goroutine that
	// met the failure, with no lock held, at most once for each, and must
	// return quickly. It needs GuestRosters.
	OnGuestRosterError func(network NetworkID, code string, err error)
	guestRosters       *guestRosters
	// guestAdmitted and revocationReceived, for tests, are told of each
	// guest admitted at its handshake, and of each pushed batch before it
	// is merged.
	guestAdmitted      func(Key)
	revocationReceived func()
	// revocationStarted and forgetting, for tests too, are told as a push
	// is first served, before it holds its guest roster, and as a Forget
	// has dropped its Network, before it closes its connections.
	revocationStarted func()
	forgetting        func()
	// tracking, for tests too, is told of each connection the Network
	// has just registered, before it checks the peer's admission again.
	tracking func(*Conn)
	// hostSecret is the loopback secret, read or made once as needed.
	hostSecret   *hostSecret
	guestPending chan struct{}
	guestStarted func()
	// Set only on the handshake-local copy for a delivered circuit.
	transitTarget bool
	guestEpoch    func() uint64
	// Invites returns the open invites, at most MaxInvites with distinct
	// nonzero IDs and distinct secrets, or none when no device may pair
	// with one. It is read once per pairing, when its first message
	// arrives; an invalid list takes no invite pairing. Optional; it needs
	// Approve.
	Invites func() []Invite
	// Approve decides a device asking to pair, with an invite or by
	// knocking, and on what terms. It may wait, until ctx ends, for a
	// person to compare the codes; it refuses one that proved a spent
	// invite, as when another device used it first. Without it, this Node
	// takes no pairing. It needs Signer.
	Approve func(ctx context.Context, p Pairing) Approval
	// RelayPairing chooses which pairings this Node also takes through its
	// relays, from devices that cannot reach it directly. Zero takes
	// invites, and no knocks.
	RelayPairing RelayPairing
	// Limits bound the Network's work; a zero field takes its default.
	Limits Limits
	// DisableCompression has this device leave stream encodings out of
	// the features it states in its handshakes: no stream of its
	// connections is compressed, and on the wire it is as a device without
	// compression (spec/compression.md). With PathRTT.Disabled too, it
	// states no features at all.
	DisableCompression bool
	// PathRTT tunes how new streams to a peer move between its paths by
	// measured round-trip time.
	PathRTT PathRTT
	// Compression chooses what this device compresses of what it sends on
	// streams that ask for compression: CompressAuto (the zero value) all
	// of it except on a connection established as end-to-end loopback,
	// CompressOff none, CompressForce all of it, loopback or not. It
	// compresses only on connections that can, within
	// Limits.CompressionMemory, and never what is written with
	// SetWriteCompression(false). It does not change what this device
	// states in its handshakes, nor what it decodes.
	Compression CompressionMode
	// LoopbackSecretFile is where this device keeps the secret the
	// devices of its user on this host share, with which two of them
	// prove to each other they are on the same host before a connection
	// counts as end-to-end loopback (spec/compression.md, Loopback): 32
	// random bytes, made by whichever device needs them first, readable by
	// their owner alone (on Windows, by their owner, SYSTEM and
	// Administrators: a file whose ACL lets anyone else at it is refused).
	// Empty takes loopback-secret under the user's cache directory
	// (os.UserCacheDir: %LocalAppData% on Windows, which roaming profiles do
	// not carry); otherwise an absolute path. The host's name goes into the
	// proofs too, so that hosts sharing a home on a network file system
	// stay apart unless they share a name; point this at a directory of the
	// host's own there. A device that can neither read nor make it claims
	// no loopback.
	LoopbackSecretFile string
	// Relays returns the external URLs at which this Node registers, so
	// that devices that cannot reach it directly reach it through them:
	// at most MaxRelays distinct ws or wss URLs ValidEndpoint takes. It is
	// called each time the Network needs the list, which may change
	// between calls, and must not block; a list that breaks those bounds
	// is logged and none is used. Nil registers at none.
	Relays func() []string
	// Extensions serve services of their own on the connections between
	// the Network's admitted devices, one service each, and those that opt
	// in (Extension.Guests) on its guests' connections too. Optional.
	Extensions []Extension
	// Passive keeps no connections of this device's own to the Network's
	// Nodes: it is reachable only over the connections it makes on demand,
	// as OpenStream needs them, which suits a device saving battery.
	// Off by default: a device keeps connected to every owner Node of
	// the roster (at most 32), retrying with backoff; keeps trying direct
	// paths to those it reaches only through a Node or a relay; and offers
	// a peer-to-peer path over a connection a Node forwards to a member.
	// A member is dialed by key through the Nodes it is connected to, so a
	// passive member is reached by no one.
	Passive bool
	// MapPorts asks the home router, by UPnP, NAT-PMP or PCP, to forward a
	// public port to each peer-to-peer path. Off by default.
	MapPorts bool
	// STUN are the host:port addresses of STUN servers asked, besides each
	// relay's, where this device's packets come from beyond its NAT: at
	// most 8 distinct ones. None by default.
	STUN []string

	peerOptions *peerOptions
	relayDial   func(context.Context, string) (*Conn, error)
}

// Network accepts and dials connections for one local device.
type Network struct {
	observedPrimary map[Key]*Conn

	cfg   Config
	hints relayHints
	// extensions routes the extension services of the connections to
	// admitted devices, shared by all of them; nil without extensions.
	extensions *mux.ExtensionTable
	// guestExtensions routes those of the extensions that serve guests,
	// for the connections of guests admitted with a share; nil without
	// one.
	guestExtensions *mux.ExtensionTable
	pending         chan struct{}
	inbox           *inbox
	done            chan struct{}

	mu sync.Mutex
	// conns maps each live connection to whether the roster has admitted
	// its peer while connected.
	conns map[*Conn]bool
	// dialing holds the connection attempt in progress to each peer.
	dialing map[Key]*dialing
	// watchers are told when the connected peers may have changed.
	watchers map[chan struct{}]struct{}
	closed   bool
	// feeds are the extensions' RoleFeeds, made and updated under feedsMu.
	feedsMu sync.Mutex
	feeds   []*RoleFeed
	// admitted is the digest of the roster's admissions the feeds last
	// took (admissions), under feedsMu.
	admitted   [32]byte
	guestEpoch uint64
	unwatch    func()
	forward    forwarding
	rtcSetups  atomic.Int32
	rtcOffers  atomic.Int32
	portmap    *portMapper
	inviteBusy map[[16]byte]bool
	peers      *peerDialer
	relays     *relayClient
	nextConn   uint64
	// paths are the peers whose paths are measured, under mu.
	paths map[Key]*pathPeer
	// idleReleaseGate is a test barrier after selection and before GOAWAY.
	idleReleaseGate func(*Conn)
	// pathDials counts the dials bringing up alternates, at most
	// maxPathDials.
	pathDials    atomic.Int32
	syncChanged  chan struct{}
	syncDebounce time.Duration
	syncInterval time.Duration
}

// New makes a Network of cfg, checking every field; it starts its
// background work (roster sync, relays, the connections to the owner
// Nodes unless Passive) at once. The caller
// serves it with ServeHTTP to take connections, and closes it with Close.
func New(cfg Config) (*Network, error) {
	if cfg.Transit != nil {
		c := *cfg.Transit
		if !c.Valid() || c.Network != cfg.Network {
			return nil, ErrRefused
		}
		cfg.Transit = &c
	}
	if !ValidApp(cfg.App) {
		return nil, errors.New("keywire: Config.App must be 1 to 64 bytes of a-z, 0-9, ., - or _")
	}
	if cfg.Roster == nil || cfg.Roster.id != cfg.Network || cfg.Roster.domain != cfg.Domain {
		return nil, errors.New("keywire: Config.Roster is required, and must match Config.Network and Config.Domain")
	}
	if !cfg.Keypair.valid() {
		return nil, errors.New("keywire: Config.Keypair must be an X25519 private key and its public key")
	}
	if cfg.Approve != nil && len(cfg.Signer.private) == 0 {
		return nil, errors.New("keywire: Config.Signer is required with Approve")
	}
	if err := checkExtensions(cfg.Extensions); err != nil {
		return nil, err
	}
	cfg.Extensions = slices.Clone(cfg.Extensions)
	if cfg.Invites != nil && cfg.Approve == nil {
		return nil, errors.New("keywire: Config.Approve is required with Invites")
	}
	if err := cfg.Limits.normalize(); err != nil {
		return nil, err
	}
	if err := cfg.PathRTT.normalize(cfg.Limits.PeerConns); err != nil {
		return nil, err
	}
	if cfg.Compression > CompressForce {
		return nil, errors.New("keywire: Config.Compression must be CompressAuto, CompressOff or CompressForce")
	}
	if cfg.LoopbackSecretFile != "" && !filepath.IsAbs(cfg.LoopbackSecretFile) {
		return nil, errors.New("keywire: Config.LoopbackSecretFile must be an absolute path")
	}
	cfg.hostSecret = &hostSecret{path: cmp.Or(cfg.LoopbackSecretFile, defaultHostSecretFile())}
	switch {
	case cfg.Guests == nil && (cfg.GuestRosters != nil || cfg.AnonymousGuestsOnly):
		return nil, errors.New("keywire: Config.GuestRosters and AnonymousGuestsOnly need Guests")
	case cfg.Guests != nil && !cfg.AnonymousGuestsOnly && cfg.GuestRosters == nil:
		return nil, errors.New("keywire: Config.Guests needs GuestRosters, or AnonymousGuestsOnly")
	case cfg.AnonymousGuestsOnly && cfg.GuestRosters != nil:
		return nil, errors.New("keywire: Config.AnonymousGuestsOnly takes no GuestRosters")
	case cfg.OnGuestRosterError != nil && cfg.GuestRosters == nil:
		return nil, errors.New("keywire: Config.OnGuestRosterError needs GuestRosters")
	}
	cfg.guestRosters = nil
	if cfg.GuestRosters != nil {
		g, err := newGuestRosters(cfg)
		if err != nil {
			return nil, err
		}
		cfg.guestRosters = g
	}
	if len(cfg.STUN) > maxSTUN || slices.ContainsFunc(cfg.STUN, func(s string) bool { return !urls.HostPort(s) }) || len(slices.Compact(slices.Sorted(slices.Values(cfg.STUN)))) != len(cfg.STUN) {
		return nil, fmt.Errorf("keywire: Config.STUN must give at most %d distinct host:port addresses", maxSTUN)
	}
	cfg.guestPending = make(chan struct{}, cfg.Limits.GuestHandshakes)
	n := &Network{
		cfg:          cfg,
		pending:      make(chan struct{}, cfg.Limits.PendingHandshakes),
		inbox:        newInbox(cfg.Limits.AcceptBacklog, cfg.Limits.AcceptQueue),
		done:         make(chan struct{}),
		conns:        map[*Conn]bool{},
		inviteBusy:   map[[16]byte]bool{},
		dialing:      map[Key]*dialing{},
		watchers:     map[chan struct{}]struct{}{},
		paths:        map[Key]*pathPeer{},
		syncChanged:  make(chan struct{}, 1),
		syncDebounce: rosterSyncDebounce,
		syncInterval: rosterSyncInterval,
	}
	n.extensions, n.guestExtensions = n.extensionTable(false), n.extensionTable(true)
	n.initPeers()
	if cfg.MapPorts {
		n.portmap = newPortMapper(cfg.DialPolicy)
	}
	var err error
	n.unwatch, err = cfg.Roster.Watch(n.rosterChanged)
	if err != nil {
		return nil, err
	}
	// Attaching is last, before any work starts: an Attach that fails
	// leaves nothing behind.
	if err := n.attachExtensions(); err != nil {
		n.unwatch()
		return nil, err
	}
	n.initRelays()
	if n.peers != nil {
		go n.dialPeers()
		go n.watchPaths()
	}
	if !cfg.PathRTT.Disabled {
		go n.measurePaths()
	}
	go n.syncChanges()
	go n.checkAdmission()
	return n, nil
}

// StatusIncompatible is the WebSocket close code, reason "incompatible
// version", of a client that offered another keywire version's
// subprotocol and not this one's: a Network, and a Relay at the URL of a
// Network it serves, close such a client with it at once.
const StatusIncompatible = int(wspath.StatusIncompatible)

// ServeHTTP accepts a WebSocket path. It returns when the connection ends or
// the request's context is done, which closes it.
func (n *Network) ServeHTTP(w http.ResponseWriter, r *http.Request) { n.serve(w, r, false) }

// Knocks is ServeHTTP that also takes knocks, for where they may come from.
func (n *Network) Knocks() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.serve(w, r, true) })
}

func (n *Network) serve(w http.ResponseWriter, r *http.Request, knocks bool) {
	select {
	case n.pending <- struct{}{}:
	default:
		if n.cfg.Observer != nil {
			n.limitObserved("PendingHandshakes", Key{})
		}
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	release := sync.OnceFunc(func() { <-n.pending })
	if wspath.RefuseOtherVersion(w, r) {
		release()
		return
	}
	conn := n.handshake(w, r, knocks, release)
	release()
	if conn == nil {
		return
	}
	select {
	case <-conn.Done():
	case <-r.Context().Done():
		_ = conn.Close()
	}
}

func (n *Network) handshake(w http.ResponseWriter, r *http.Request, knocks bool, release func()) (result *Conn) {
	var failure error
	ctx := r.Context()
	if n.cfg.Observer != nil {
		var end observe.EndFunc
		ctx, end = n.startObserved(ctx, observe.Op{Name: "keywire.accept", Attrs: []observe.Attr{observe.MS("route", "direct"), observe.MS("transport", "websocket")}})
		defer func() {
			e := n.acceptEnd(ctx, failure)
			if result != nil {
				e.Attrs = append(e.Attrs, observe.S("peer", result.peer.Key.String()))
			} else if failure == nil {
				e.Class = observe.ClassRefused
			}
			end(e)
		}()
	}

	ws, err := wspath.Accept(w, r, maxWireMessage)
	if err != nil {
		failure = err
		return nil
	}
	base := ctx
	ctx, cancel := context.WithTimeout(ctx, n.cfg.Limits.HandshakeTimeout)
	defer cancel()
	cfg := n.cfg
	cfg.guestStarted = release
	cfg.guestEpoch = n.guestRevocation
	hs, peer, err := acceptHandshake(ctx, base, ws, cfg, knocks)
	if err != nil {
		failure = err
		_ = ws.Close()
		return nil
	}
	return n.track(n.acceptedConn(ws, hs, peer), true)
}

// dial connects to the device with static key remote at a WebSocket URL.
func (n *Network) dial(ctx context.Context, url string, remote Key) (result *Conn, resultErr error) {
	stage := "transport"
	if n.cfg.Observer != nil {
		var end observe.EndFunc
		ctx, end = n.startObserved(ctx, observe.Op{Name: "keywire.dial", Attrs: []observe.Attr{observe.S("peer", remote.String()), observe.MS("route", "direct"), observe.MS("transport", "websocket"), observe.S("endpoint", observedEndpoint(url))}})
		operationCtx := ctx
		defer func() {
			e := n.dialEnd(operationCtx, resultErr)
			e.Attrs = append(e.Attrs, observe.MS("stage", stage))
			end(e)
		}()
	}

	if err := checkURL(url); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, n.cfg.Limits.HandshakeTimeout)
	defer cancel()
	ws, err := wspath.Dial(dialpolicy.WithPolicy(ctx, n.cfg.DialPolicy), url, maxWireMessage)
	if err != nil {
		return nil, err
	}
	stage = "handshake"
	hs, err := dialHandshakeOn(ctx, ws, n.cfg.App, n.cfg.Network, n.cfg.Keypair, remote, n.cfg.Roster.Credentials(n.cfg.Keypair.Public), n.cfg.features(), n.cfg.hostSecret)
	if err != nil {
		_ = ws.Close()
		return nil, err
	}
	stage = "admission"
	c := n.track(newConn(ws, hs, n.cfg.Roster.peer(remote), true, n.cfg.Limits, n.cfg.Roster, n.setupConn), false)
	if c == nil {
		return nil, ErrClosed
	}
	return c, nil
}

// track registers c until it closes; it returns nil if the Network closed
// or guest admission is refused.
func (n *Network) track(c *Conn, accepted bool) *Conn {
	upgrade := n.upgradesMember(c)
	managedRelay := c.peer.Relayed && n.managed(c)
	n.mu.Lock()
	revoked := c.peer.Role == RoleGuest && c.peer.Guest.shared && c.peer.Guest.epoch != n.guestEpoch
	if n.closed || revoked || !n.guestSlotLocked(c) {
		n.mu.Unlock()
		_ = c.Close()
		return nil
	}
	if managedRelay {
		if cur := n.primaryLocked(c.peer.Key); cur != nil && cur.peer.Relayed && n.negotiatedManaged(cur) {
			p := n.pathPeerLocked(c.peer.Key)
			if p.chosen == nil {
				p.chosen = cur
			}
			p.guardUntil = time.Now().Add(time.Minute)
		}
	}
	n.nextConn++
	c.order = n.nextConn
	c.net = n
	c.since = time.Now()
	c.pathUsed = c.since
	n.conns[c] = accepted || c.Peer().Role != 0
	if c.observer != nil {
		c.upObserved()
	}
	if c.Peer().Role != RoleGuest && !c.guestLink {
		n.registerForwarding(c)
		n.registerRTC(c)
	}
	if upgrade {
		// Added while open, so that Close waits for it.
		n.peers.upgrades.Add(1)
	}
	n.mu.Unlock()
	if upgrade {
		go n.upgradeMember(c)
	}
	if n.cfg.tracking != nil {
		n.cfg.tracking(c)
	}
	// A roster change during the handshake, before readmit could see c,
	// is caught here: an accepted peer no longer admitted is closed; a
	// dialed one is revoked, as readmit would have, if it was admitted
	// when its handshake ended or the roster has since revoked its key.
	if c.peer.Role != RoleGuest && !c.guestLink {
		if _, _, ok := n.cfg.Roster.Admit(c.peer.Key); !ok {
			switch {
			case accepted:
				if c.observer != nil {
					c.terminalObserved("revoked")
				}
				_ = c.Close()
			case c.peer.Role != 0 || n.cfg.Roster.Revoked(c.peer.Key):
				c.revoke()
			}
		}
	}
	// A Network guest judged before any guest roster changed (its own
	// Network's tracked, pushed to or forgotten) is judged again, now that
	// a later change's sweep would find it.
	if accepted && n.judgedStale(c) && !n.guestAdmitted(c) {
		if c.observer != nil {
			c.terminalObserved("revoked")
		}
		_ = c.Close()
	}
	n.connectExtensions(c)
	close(c.tracked)
	// Both ends rank their live connections alike, so they keep the same
	// one.
	n.probePeer(c)
	if c.Peer().Role == RoleOwner {
		n.wakePeers()
	}
	if c.sync != nil {
		n.syncConnection(c, !accepted, n.syncInterval)
	}
	if c.sync != nil {
		n.refreshRelayHints(c)
	}
	c.expireGuest()
	n.peersMoved()
	c.sess.AfterClose(func() {
		n.mu.Lock()
		delete(n.conns, c)
		if c.observer != nil {
			c.downObserved()
		}
		n.mu.Unlock()
		// Its streams waiting to be accepted failed with it.
		n.inbox.drop(c)
		n.peersMoved()
		if errors.Is(c.sess.Err(), mux.ErrDrained) {
			n.wakePeers()
		} else {
			n.peersChanged(c.Peer().Key, false)
		}
	})
	return c
}

func (n *Network) isOwner() bool {
	return n.cfg.isOwner()
}

func (c *Config) isOwner() bool {
	if c.Roster == nil {
		return false
	}
	role, _, ok := c.Roster.Admit(c.Keypair.Public)
	return ok && role == RoleOwner
}

// Close stops accepting and closes every connection.
func (n *Network) Close() error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		<-n.relays.done
		if n.peers != nil {
			<-n.peers.done
			n.peers.upgrades.Wait()
		}
		return nil
	}
	n.closed = true
	close(n.done)
	conns := n.conns
	n.conns = nil
	n.mu.Unlock()
	n.inbox.close()
	n.unwatch()
	n.endFeeds()
	<-n.relays.done
	for c := range conns {
		if c.observer != nil {
			c.terminalObserved("network_closed")
		}
		_ = c.Close()
	}
	if n.peers != nil {
		<-n.peers.done
		n.peers.upgrades.Wait()
	}
	return nil
}

// rosterChanged sends a final roster before closing connections whose peer
// is no longer admitted. A dialed peer the roster has never admitted, such
// as a Node being joined, stays connected, unless the roster revokes it.
func (n *Network) rosterChanged() {
	n.updateFeeds()
	n.peersChanged(Key{}, true)
	select {
	case n.syncChanged <- struct{}{}:
	default:
	}
	n.notifyGuestPushers()
	n.readmit()
}

// admissionCheck bounds how long a member stays connected once its grant
// lapses, which changes no record and so is not a roster change.
const admissionCheck = time.Minute

// checkAdmission readmits connected peers every admissionCheck.
func (n *Network) checkAdmission() {
	tick := time.NewTicker(admissionCheck)
	defer tick.Stop()
	for {
		select {
		case <-n.done:
			return
		case <-tick.C:
			// A member's standing lapses with no roster change.
			n.updateFeeds()
			n.readmit()
		}
	}
}

// readmit closes, after a final roster, connections whose peer the roster
// no longer admits: those on which it had been admitted, and dialed ones
// to a key it has since revoked.
func (n *Network) readmit() {
	n.mu.Lock()
	conns := make([]*Conn, 0, len(n.conns))
	for c := range n.conns {
		conns = append(conns, c)
	}
	n.mu.Unlock()
	for _, c := range conns {
		if c.Peer().Role == RoleGuest || c.guestLink {
			continue
		}
		_, _, ok := n.cfg.Roster.Admit(c.Peer().Key)
		n.mu.Lock()
		admitted, live := n.conns[c]
		if live && ok {
			n.conns[c] = true
		}
		n.mu.Unlock()
		if live && !ok && (admitted || n.cfg.Roster.Revoked(c.peer.Key)) {
			c.revoke()
		}
	}
}
