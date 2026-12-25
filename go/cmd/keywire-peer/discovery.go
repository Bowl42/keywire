package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/dialpolicy"
	"github.com/openvandra/keywire/go/discovery"
)

// listedAt starts a Node of a Network of its own, which names itself,
// registered at the relay at url alone; it publishes its listing there
// (nearby, a reach code, info and the Network's name proof) and looks it
// up there as a browser does, with the Go client. It tells what it found,
// for the tests of a relay of another implementation: the Node's key and
// Network, the code, the key the code found, and the keys and Network
// names nearby listed.
func listedAt(url string) map[string]string {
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
		{Kind: keywire.GrantOwnerAdd, Signing: signer.Public(), Noise: kp.Public, Name: "Interop listing"},
		{Kind: keywire.GrantNetwork, Name: "Interop home"},
	} {
		if err := roster.Grant(signer, g); err != nil {
			log.Fatal(err)
		}
	}
	n, err := keywire.New(keywire.Config{
		App: interopApp, Network: network, Keypair: kp, Roster: roster, Signer: signer,
		Limits: keywire.DefaultLimits(), Relays: func() []string { return []string{url} },
		LoopbackSecretFile: loopbackSecret,
	})
	if err != nil {
		log.Fatal(err)
	}
	p, err := discovery.NewPublisher(n, discovery.PublisherOptions{})
	if err != nil {
		log.Fatal(err)
	}
	code, err := p.Publish(discovery.Listing{
		Nearby: true, ReachTTL: discovery.MaxReachTTL, Info: []byte("listed"),
		NameRecords: roster.NameProof(kp.Public, discovery.MaxNameRecords),
	})
	if err != nil {
		log.Fatal(err)
	}
	out := map[string]string{"listedKey": kp.Public.String(), "listedNetwork": hex.EncodeToString(network[:]), "listedCode": code}
	var c discovery.Client
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		if found, ok, err := c.Reach(ctx, url, strings.ToLower(code)); err == nil && ok {
			out["listedReach"] = found.Key.String()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	near, err := c.Nearby(ctx, url)
	if err != nil {
		out["listedNearby"] = "error: " + err.Error()
		return out
	}
	var listed []string
	for _, nd := range near {
		listed = append(listed, nd.Key.String()+"/"+nd.NetworkName+"/"+string(nd.Info))
	}
	out["listedNearby"] = strings.Join(listed, ",")
	return out
}

// startDiscoveryRelay serves a Relay with discovery, its endpoints beside
// it, for the TypeScript client of keywire/discovery.
func startDiscoveryRelay() string {
	finder, err := discovery.New(discovery.Options{})
	if err != nil {
		log.Fatal(err)
	}
	r, err := keywire.NewRelay(keywire.RelayConfig{ClientAddr: finder.ClientAddr, Services: map[byte]keywire.RelayService{keywire.DiscoveryService: finder}})
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/nearby", finder.Handler())
	mux.Handle("/reach", finder.Handler())
	mux.Handle("/", r)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	go func() { log.Fatal(http.Serve(ln, mux)) }()
	return "ws://" + ln.Addr().String()
}

// publishDiscovery gives n's listing, nearby with a reach code and info,
// to the discovery relay at url, and returns the code once the relay
// finds it.
func publishDiscovery(n *keywire.Network, url string) string {
	p, err := discovery.NewPublisher(n, discovery.PublisherOptions{})
	if err != nil {
		log.Fatal(err)
	}
	code, err := p.Publish(discovery.Listing{Nearby: true, ReachTTL: discovery.MaxReachTTL, Info: []byte("interop")})
	if err != nil {
		log.Fatal(err)
	}
	client, cleanup, err := dialpolicy.HTTPClient(context.Background(), &http.Client{Timeout: 10 * time.Second})
	if err != nil {
		log.Fatal(err)
	}
	defer cleanup()
	body, _ := json.Marshal(map[string]string{"code": code})
	at := "http" + url[len("ws"):] + "/reach"
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		res, err := client.Post(at, "application/json", bytes.NewReader(body))
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return code
			}
		}
	}
	log.Fatal("the discovery listing never reached the relay")
	return ""
}
