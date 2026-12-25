package main

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

// memberGreeting is what the member writes on the stream it opens when
// asked to call back.
const memberGreeting = "hello from member"

// callBack is what a device writes on a stream to have the member call it
// back: once its connection to the device has gone, the member opens a
// stream to it by key, which a Node forwards.
const callBack = "call back"

// memberDevice makes a member of the Network, granted in roster, whose
// device copies roster's records after the grant.
func memberDevice(network keywire.NetworkID, roster *keywire.Roster, signer keywire.Signer) (keywire.Keypair, *keywire.Roster) {
	kp, err := keywire.GenerateKeypair()
	if err != nil {
		log.Fatal(err)
	}
	if err := roster.Grant(signer, keywire.Grant{Kind: keywire.GrantMember, Noise: kp.Public, Name: "Go member", Expires: time.Now().Add(30 * 24 * time.Hour)}); err != nil {
		log.Fatal(err)
	}
	own, err := keywire.OpenRoster(network, keywire.MemoryRosterStore(), time.Now)
	if err != nil {
		log.Fatal(err)
	}
	return kp, own
}

// startMember runs the member, connected to the Node at nodeURL and kept
// connected to the Network's Nodes, and serves it on loopback too.
func startMember(network keywire.NetworkID, kp keywire.Keypair, roster, source *keywire.Roster, nodeURL string, node keywire.Key) (*keywire.Network, string) {
	if _, err := roster.Apply(source.Records()); err != nil {
		log.Fatal(err)
	}
	n, err := keywire.New(keywire.Config{App: interopApp, Network: network, Keypair: kp, Roster: roster, Limits: keywire.DefaultLimits(), LoopbackSecretFile: loopbackSecret})
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	go func() { log.Fatal(http.Serve(ln, n)) }()
	go serveMember(n)
	connect(n, nodeURL, node)
	return n, "ws://" + ln.Addr().String()
}

// serveMember echoes every stream, but one that asks it to call back.
func serveMember(n *keywire.Network) {
	for {
		st, err := n.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go func() {
			head := make([]byte, len(callBack))
			count, err := io.ReadFull(st, head)
			if count == len(callBack) && string(head) == callBack {
				_, _ = st.Write([]byte("ok"))
				_ = st.CloseWrite()
				callPeer(n, st.Peer().Key)
				return
			}
			_, _ = st.Write(head[:count])
			if err == nil {
				_, _ = io.Copy(st, st)
			}
			_ = st.CloseWrite()
		}()
	}
}

// callPeer waits, a while at most, until no connection to key is left,
// then opens a stream to it and greets it.
func callPeer(n *keywire.Network, key keywire.Key) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for n.Connected(key) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(20 * time.Millisecond):
		}
	}
	st, err := n.OpenStream(ctx, key)
	if err != nil {
		log.Printf("calling back %s: %v", key, err)
		return
	}
	_, _ = st.Write([]byte(memberGreeting))
	_ = st.CloseWrite()
}

// held waits until n holds a connection to key.
func held(n *keywire.Network, key keywire.Key) {
	deadline := time.Now().Add(10 * time.Second)
	for !n.Connected(key) {
		if time.Now().After(deadline) {
			log.Fatalf("no connection to %s", key)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
