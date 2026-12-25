package main

import (
	"context"
	"crypto/rand"
	"log"
	"time"

	"github.com/openvandra/keywire/go"
)

// forwardNode configures a second owner Node, reachable by clients only
// through the echo Node, which it is directly connected to.
func forwardNode(network keywire.NetworkID, source *keywire.Roster, signer keywire.Signer) (keywire.Config, keywire.Key, keywire.NodeID) {
	kp, err := keywire.GenerateKeypair()
	if err != nil {
		log.Fatal(err)
	}
	var seed [32]byte
	_, _ = rand.Read(seed[:])
	owner := keywire.NewSigner(seed)
	if err := source.Grant(signer, keywire.Grant{Kind: keywire.GrantOwnerAdd, Signing: owner.Public(), Noise: kp.Public, Name: "Forward target"}); err != nil {
		log.Fatal(err)
	}
	var node keywire.NodeID
	for _, o := range source.Owners() {
		if o.NoiseKey == kp.Public {
			node = o.Node
		}
	}
	roster, err := keywire.OpenRoster(network, keywire.MemoryRosterStore(), time.Now)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := roster.Apply(source.Records()); err != nil {
		log.Fatal(err)
	}
	return keywire.Config{App: interopApp, Network: network, Keypair: kp, Roster: roster, Signer: owner, Limits: keywire.DefaultLimits()}, kp.Public, node
}

// connect links the echo Node to the forward target before clients start.
func connect(n *keywire.Network, url string, key keywire.Key) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := n.Connect(ctx, url, key); err != nil {
		log.Fatal(err)
	}
}
