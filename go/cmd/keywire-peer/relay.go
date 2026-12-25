package main

import (
	"encoding/hex"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/openvandra/keywire/go"
)

// startRelay serves a Relay on loopback for clients to reach the forward
// target through.
func startRelay() string {
	// Every test environment pairs through this Relay at once.
	r, err := keywire.NewRelay(keywire.RelayConfig{PairSessionsPerNode: 64, PairsPerNodeMinute: 64})
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	go func() { log.Fatal(http.Serve(ln, r)) }()
	return "ws://" + ln.Addr().String()
}

// registered waits until n holds a session with each of its Relays.
func registered(n *keywire.Network) {
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		ready := true
		for _, s := range n.RelayStatus() {
			ready = ready && s.Connected
		}
		if ready {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	log.Fatalf("relay registration timed out: %+v", n.RelayStatus())
}

func credentials(r *keywire.Roster, key keywire.Key) string {
	var out []string
	for _, record := range r.Credentials(key) {
		out = append(out, hex.EncodeToString(record))
	}
	return strings.Join(out, ",")
}
