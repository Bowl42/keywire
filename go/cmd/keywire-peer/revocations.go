package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"log"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

// revocationPeer is a Node serving Network guests, for the guest
// revocation tests: a guest of any Network redeems revocationInvite (its
// key's seed is revocationInviteSeed) for a share of its own, and pushes
// its Network's revocations to the Node as it connects with it.
func revocationPeer() map[string]string {
	signer := keywire.NewSigner([32]byte{45})
	kp, err := keywire.GenerateKeypair()
	if err != nil {
		log.Fatal(err)
	}
	network := keywire.GenesisNetwork(signer.Public())
	roster, err := keywire.OpenRoster(network, keywire.MemoryRosterStore(), time.Now)
	if err != nil {
		log.Fatal(err)
	}
	for _, grant := range []keywire.Grant{
		{Kind: keywire.GrantOwnerAdd, Signing: signer.Public(), Noise: kp.Public, Name: "Revocation Node"},
		{Kind: keywire.GrantNode, Name: "Revocation Node"},
	} {
		if err := roster.Grant(signer, grant); err != nil {
			log.Fatal(err)
		}
	}
	guests := &domainGuests{}
	node, url := start(keywire.Config{App: interopApp, Network: network, Keypair: kp, Signer: signer, Roster: roster, Guests: guests, GuestRosters: keywire.MemoryGuestRosterStore(), Passive: true}, func(keywire.Key) string { return Greeting })
	guests.node.Store(node)
	seed := [32]byte{46}
	private := ed25519.NewKeyFromSeed(seed[:])
	invite, err := node.SignInvite(echoShare, ed25519.PublicKey(private[32:]), []byte("echo"), time.Now().Add(time.Hour))
	if err != nil {
		log.Fatal(err)
	}
	return map[string]string{"revocationURL": url, "revocationNetwork": hex.EncodeToString(network[:]), "revocationKey": kp.Public.String(), "revocationInvite": hex.EncodeToString(invite), "revocationInviteSeed": hex.EncodeToString(seed[:])}
}
