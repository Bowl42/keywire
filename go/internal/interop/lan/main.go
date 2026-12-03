// Command lan is the Go peer for multicast discovery interoperability tests.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	keywire "github.com/Bowl42/keywire/go"
	"github.com/Bowl42/keywire/go/nodekit/lan"
)

func advert(service string) lan.Advert {
	var network keywire.NetworkID
	var key keywire.Key
	for i := range network {
		network[i] = 1
		key[i] = 2
	}
	return lan.Advert{
		Service: service, Network: network, Key: key,
		Name: "Synthetic Node’s", NetworkName: "Synthetic Network",
		Port: 7878, Path: "/knock",
		Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.20")},
	}
}

func run() error {
	if len(os.Args) != 3 {
		return fmt.Errorf("expected mode and service")
	}
	a := advert(os.Args[2])
	switch os.Args[1] {
	case "advertise":
		var server lan.Advertiser
		if err := server.Set(a); err != nil {
			return err
		}
		defer server.Close()
		if err := json.NewEncoder(os.Stdout).Encode(map[string]bool{"ready": true}); err != nil {
			return err
		}
		var stop [1]byte
		_, err := io.ReadFull(os.Stdin, stop[:])
		return err
	case "discover":
		found, err := lan.Discover(context.Background(), a.Service, 3*time.Second)
		if err != nil {
			return err
		}
		for _, node := range found {
			if node.Network == a.Network && node.Key == a.Key && node.Name == a.Name &&
				node.NetworkName == a.NetworkName && node.URL == "ws://192.168.1.20:7878/knock" {
				return json.NewEncoder(os.Stdout).Encode(map[string]bool{"found": true})
			}
		}
		return fmt.Errorf("advertisement not found among %d entries", len(found))
	default:
		return fmt.Errorf("unknown mode %q", os.Args[1])
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
