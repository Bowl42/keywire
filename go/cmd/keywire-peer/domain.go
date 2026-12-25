package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"log"
	"sync/atomic"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

// domainPeer exercises a non-default namespace beside the default peers.
func domainPeer(client keywire.Key) map[string]string {
	domain, err := keywire.NewDomain("interop.example")
	if err != nil {
		log.Fatal(err)
	}
	signer := keywire.NewSigner([32]byte{37})
	kp, err := keywire.GenerateKeypair()
	if err != nil {
		log.Fatal(err)
	}
	network := keywire.GenesisNetwork(signer.Public(), domain)
	roster, err := keywire.OpenRoster(network, keywire.MemoryRosterStore(), time.Now, domain)
	if err != nil {
		log.Fatal(err)
	}
	for _, grant := range []keywire.Grant{
		{Kind: keywire.GrantOwnerAdd, Signing: signer.Public(), Noise: kp.Public, Name: "Domain owner"},
		{Kind: keywire.GrantNode, Name: "Domain owner"},
		{Kind: keywire.GrantMember, Noise: client, Name: "Client", Expires: time.Now().Add(time.Hour)},
	} {
		if err := roster.Grant(signer, grant); err != nil {
			log.Fatal(err)
		}
	}
	guests := &domainGuests{}
	node, url := start(keywire.Config{App: interopApp, Domain: domain, Network: network, Keypair: kp, Signer: signer, Roster: roster, Guests: guests, GuestRosters: keywire.MemoryGuestRosterStore(), Passive: true}, func(keywire.Key) string { return Greeting })
	guests.node.Store(node)
	seed := [32]byte{38}
	private := ed25519.NewKeyFromSeed(seed[:])
	invite, err := node.SignInvite(echoShare, ed25519.PublicKey(private[32:]), []byte("echo"), time.Now().Add(time.Hour))
	if err != nil {
		log.Fatal(err)
	}
	pub := signer.Public()
	return map[string]string{"domain": domain.String(), "domainURL": url, "domainNetwork": hex.EncodeToString(network[:]), "domainKey": kp.Public.String(), "domainGenesisKey": hex.EncodeToString(pub[:]), "domainCredentials": credentials(roster, client), "domainInvite": hex.EncodeToString(invite), "domainInviteSeed": hex.EncodeToString(seed[:])}
}

type domainGuests struct {
	node atomic.Pointer[keywire.Network]
}

func (*domainGuests) Admit(share [16]byte, _ keywire.Grantee) ([]byte, time.Time, bool) {
	return []byte("echo"), time.Time{}, share == echoShare
}

// Accept grants a guest that proved its Network's name "named:" and the
// name, so the dialer sees what the Node verified.
func (g *domainGuests) Accept(_ context.Context, request keywire.AcceptRequest) ([]byte, error) {
	grant := request.Grant
	if request.NetworkName != "" {
		grant = []byte("named:" + request.NetworkName)
	}
	return g.node.Load().SignShare(request.Share, request.Grantee, grant, time.Time{})
}
