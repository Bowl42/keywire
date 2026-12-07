// Command keywire-peer is a Node-side peer for cross-language transport
// tests. It admits one client key, plus any device that pairs with the
// invite secret (reusable, since several test environments share the peer),
// echoes every stream it accepts, and opens one stream of its own to each
// device as it connects, sending its pairing code for paired peers or a
// greeting. The echo Node and the forward target each serve a State
// (state.go). A Go member connected to the echo Node echoes the streams
// devices open to it through the Node, and calls back, through the Node, a
// device that asks.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	keywire "github.com/Bowl42/keywire/go"
)

// Greeting is what the server writes on the stream it opens.
const Greeting = "hello from node"

func main() {
	traceState := flag.Bool("state-trace", false, "inject trace context on outbound State sync; trace-syncs query counts successful exchanges by peer")
	allow := flag.String("allow", "", "hex X25519 public key of the admitted client")
	invite := flag.String("invite", "", "hex pairing secret")
	extraRelay := flag.String("relay", "", "another relay the forward target registers at")
	guestKey := flag.String("guest", "", "hex X25519 public key of an anonymous guest the forward target signs a share for")
	discoveryRelay := flag.String("discovery-relay", "", "a relay serving discovery at which a Node of a Network of its own lists itself, looked up there with the Go client")
	oracle := flag.Bool("inflate-oracle", false, "decode compressed stream directions from stdin, for differential tests, and exit")
	deflateOracle := flag.Bool("deflate-oracle", false, "encode messages from stdin as one compressed stream direction, for differential tests, and exit")
	flag.StringVar(&loopbackSecret, "loopback-secret", "", "absolute path of the loopback secret file every Network of the peer uses (keywire's default if empty)")
	flag.Parse()
	if *deflateOracle {
		deflateOracleRun(os.Stdin, os.Stdout)
		return
	}
	if *oracle {
		inflateOracle(os.Stdin, os.Stdout)
		return
	}
	client, err := hex.DecodeString(*allow)
	if err != nil || len(client) != 32 {
		log.Fatal("-allow must be a 32-byte hex key")
	}
	secret, err := hex.DecodeString(*invite)
	if err != nil || len(secret) != 32 {
		log.Fatal("-invite must be a 32-byte hex secret")
	}
	open := []keywire.Invite{{ID: [16]byte{1}, Secret: [32]byte(secret)}}
	var mu sync.Mutex
	codes := make(map[keywire.Key]string)

	kp, err := keywire.GenerateKeypair()
	if err != nil {
		log.Fatal(err)
	}
	var seed [32]byte
	_, _ = rand.Read(seed[:])
	signer := keywire.NewSigner(seed)
	network := keywire.GenesisNetwork(signer.Public())
	roster, err := keywire.OpenRoster(network, keywire.MemoryRosterStore(), time.Now)
	if err != nil {
		log.Fatal(err)
	}
	for _, g := range []keywire.Grant{
		{Kind: keywire.GrantOwnerAdd, Signing: signer.Public(), Noise: kp.Public, Name: "Echo"},
		{Kind: keywire.GrantMember, Noise: keywire.Key(client), Name: "Client", Expires: time.Now().Add(30 * 24 * time.Hour)},
	} {
		if err := roster.Grant(signer, g); err != nil {
			log.Fatal(err)
		}
	}
	memberKey, memberRoster := memberDevice(network, roster, signer)
	// The second peer shares the network but never receives paired grants directly.
	fresh, err := keywire.OpenRoster(network, keywire.MemoryRosterStore(), time.Now)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := fresh.Apply(roster.Records()); err != nil {
		log.Fatal(err)
	}
	// The plain Node states no features, as an implementation without
	// compression would.
	plain, err := keywire.OpenRoster(network, keywire.MemoryRosterStore(), time.Now)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := plain.Apply(roster.Records()); err != nil {
		log.Fatal(err)
	}
	forward, forwardKey, forwardNodeID := forwardNode(network, roster, signer)
	courier, err := keywire.OpenRoster(network, keywire.MemoryRosterStore(), time.Now)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := courier.Apply(roster.Records()); err != nil {
		log.Fatal(err)
	}
	if err := courier.Grant(signer, keywire.Grant{Kind: keywire.GrantMember, Noise: keywire.Key{73}, Name: "Courier record", Expires: time.Now().Add(time.Hour)}); err != nil {
		log.Fatal(err)
	}
	var courierRecord string
	for _, env := range courier.Records() {
		known := false
		for _, held := range roster.Records() {
			if bytes.Equal(env, held) {
				known = true
			}
		}
		if !known {
			courierRecord = hex.EncodeToString(env)
		}
	}
	// The main Node serves a State: owned collections, logs, blobs, a
	// query, a channel and commands, and a shared collection its devices
	// replicate through it.
	shared := newState(*traceState)
	// The main Node takes the widest windows, which a TypeScript client
	// must honour.
	widest := keywire.DefaultLimits()
	widest.StreamWindow, widest.ConnWindow = 16<<20, 64<<20
	node, url := start(keywire.Config{
		App:     interopApp,
		Network: network, Keypair: kp, Roster: roster, Signer: signer,
		Extensions: []keywire.Extension{shared.Extension(), statementCheck(roster)},
		Invites:    func() []keywire.Invite { return open },
		Approve: func(_ context.Context, p keywire.Pairing) keywire.Approval {
			mu.Lock()
			defer mu.Unlock()
			if len(codes) >= 256 {
				return keywire.Approval{}
			}
			codes[p.Key] = p.Code
			return keywire.Approval{Allow: true}
		},
		Limits: widest,
	}, func(key keywire.Key) string {
		mu.Lock()
		defer mu.Unlock()
		if code := codes[key]; code != "" {
			return code
		}
		return Greeting
	})
	// The second peer registers at a relay serving discovery, and lists
	// itself there.
	discoveryURL := startDiscoveryRelay()
	freshNet, freshURL := start(keywire.Config{
		App:     interopApp,
		Network: network, Keypair: kp, Roster: fresh, Limits: keywire.DefaultLimits(),
		Relays: func() []string { return []string{discoveryURL} },
	}, func(keywire.Key) string { return Greeting })
	reachCode := publishDiscovery(freshNet, discoveryURL)
	_, plainURL := start(keywire.Config{
		App: interopApp, Network: network, Keypair: kp, Roster: plain, Limits: keywire.DefaultLimits(),
		DisableCompression: true,
	}, func(keywire.Key) string { return Greeting })
	relayURL := startRelay()
	relays := []string{relayURL}
	if *extraRelay != "" {
		relays = append(relays, *extraRelay)
	}
	for len(relays) < 5 {
		relays = append(relays, startRelay())
	}
	forward.Relays = func() []string { return relays }
	if err := forward.Roster.Grant(forward.Signer, keywire.Grant{Kind: keywire.GrantNode, Name: "Forward target", Relays: relays[:2]}); err != nil {
		log.Fatal(err)
	}
	// The forward target, reachable only through the Relay, lets in any
	// device that pairs with the invite or knocks through it.
	forward.Invites = func() []keywire.Invite { return open }
	// A knock is let in, unless it brings data other than this; so is a
	// device with the invite.
	forward.Approve = func(_ context.Context, p keywire.Pairing) keywire.Approval {
		return keywire.Approval{Allow: p.Method == keywire.PairInvite || len(p.Request.Data) == 0 || string(p.Request.Data) == "interop data"}
	}
	forward.RelayPairing = keywire.RelayPairInvite | keywire.RelayPairKnock
	forward.Guests, forward.GuestRosters = echoGuests{}, keywire.MemoryGuestRosterStore()
	// It serves a State of its own too: a second Node of the Network whose
	// owned collections are its own.
	forward.Extensions = []keywire.Extension{guestEcho(), newState(*traceState).Extension()}
	// Every test environment and crypto backend pairs through the relays
	// with this Node at once.
	forward.Limits.RelayPairings = 64
	forwarder, forwardURL := start(forward, func(keywire.Key) string { return Greeting })
	connect(node, forwardURL, forwardKey)
	// The echo Node publishes where it is reached, for clients that find
	// it in the roster.
	if err := roster.Grant(signer, keywire.Grant{Kind: keywire.GrantNode, Name: "Echo", Endpoints: []string{url}}); err != nil {
		log.Fatal(err)
	}
	registered(forwarder)
	member, memberURL := startMember(network, memberKey, memberRoster, roster, url, kp.Public)
	// Devices reach the member through the echo Node from the start.
	held(node, memberKey.Public)
	held(member, kp.Public)
	out := map[string]string{
		"url": url, "freshURL": freshURL, "key": kp.Public.String(), "network": hex.EncodeToString(network[:]),
		"forwardKey": forwardKey.String(), "forwardNode": forwardNodeID.String(), "courierRecord": courierRecord,
		"relayURL": relayURL, "forwardRelays": strings.Join(relays, ","), "clientCredentials": credentials(roster, keywire.Key(client)),
		"memberKey": memberKey.Public.String(), "memberURL": memberURL,
		"discoveryURL": discoveryURL, "reachCode": reachCode, "plainURL": plainURL,
	}
	out["ownerStatement"], out["ownerProof"] = ownerStatement(roster, signer, network)
	if *guestKey != "" {
		out["guestShare"] = anonymousShare(forwarder, *guestKey)
	}
	if *discoveryRelay != "" {
		for k, v := range listedAt(*discoveryRelay) {
			out[k] = v
		}
	}
	for k, v := range domainPeer(keywire.Key(client)) {
		out[k] = v
	}
	for k, v := range revocationPeer() {
		out[k] = v
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
	select {}
}

// loopbackSecret is the -loopback-secret flag: where tests keep the
// secret, away from the user's cache directory.
var loopbackSecret string

func start(cfg keywire.Config, greeting func(keywire.Key) string) (*keywire.Network, string) {
	cfg.LoopbackSecretFile = loopbackSecret
	n, err := keywire.New(cfg)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	go func() { log.Fatal(http.Serve(ln, n)) }()
	go echo(n)
	go greet(n, greeting)
	return n, "ws://" + ln.Addr().String()
}

// echo echoes every stream a device opens, or sends the burst it asks
// for (burst.go).
func echo(n *keywire.Network) {
	for {
		st, err := n.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go echoOrBurst(st)
	}
}

// greet opens a stream to each device as it connects, or connects again,
// compressed where the connection can be.
func greet(n *keywire.Network, greeting func(keywire.Key) string) {
	since := map[keywire.Key]time.Time{}
	n.Watch(context.Background(), func(peers []keywire.PeerState) {
		for _, p := range peers {
			if since[p.Peer.Key].Equal(p.Since) {
				continue
			}
			since[p.Peer.Key] = p.Since
			go func() {
				st, err := n.OpenStream(context.Background(), p.Peer.Key, keywire.WithCompression())
				if err != nil {
					return
				}
				_, _ = st.Write([]byte(greeting(p.Peer.Key)))
				_ = st.CloseWrite()
			}()
		}
	})
}

// interopApp is the application identifier every interop peer uses.
const interopApp = "interop"
