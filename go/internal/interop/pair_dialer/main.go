// Command pair_dialer pairs with a device as a Go dialer, for the interoperability tests of other implementations.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	keywire "github.com/Bowl42/keywire/go"
	"log"
	"os"
	"time"
)

func run(args []string) error {
	if len(args) != 5 {
		return errors.New("expected URL, network, remote key, secret, and kind")
	}
	var network keywire.NetworkID
	var remote keywire.Key
	data, err := hex.DecodeString(args[1])
	if err != nil || len(data) != len(network) {
		return errors.New("invalid network")
	}
	copy(network[:], data)
	data, err = hex.DecodeString(args[2])
	if err != nil || len(data) != len(remote) {
		return errors.New("invalid remote key")
	}
	copy(remote[:], data)
	var secret []byte
	if args[3] != "knock" {
		secret, err = hex.DecodeString(args[3])
		if err != nil || len(secret) != 32 {
			return errors.New("invalid secret")
		}
	}
	kp, err := keywire.GenerateKeypair()
	if err != nil {
		return err
	}
	roster, err := keywire.OpenRoster(network, keywire.MemoryRosterStore(), time.Now)
	if err != nil {
		return err
	}
	var signer keywire.Signer
	req := keywire.PairRequest{Kind: keywire.PairDevice, Name: "go-device"}
	if args[4] == "node" {
		signer = keywire.NewSigner([32]byte{55})
		req.Kind, req.SigningKey = keywire.PairNode, signer.Public()
	}
	n, err := keywire.New(keywire.Config{App: "interop", Network: network, Keypair: kp, Roster: roster, Signer: signer, Limits: keywire.DefaultLimits(), Passive: true})
	if err != nil {
		return err
	}
	defer func() { _ = n.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	records, err := n.Pair(ctx, args[0], remote, secret, req, func(code string) { fmt.Println(code) })
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return errors.New("no credentials")
	}
	return nil
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}
