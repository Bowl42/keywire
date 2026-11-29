package keywire

import (
	"context"
	"io"
	"slices"
	"testing"
	"time"
)

// Streams a peer opens reach AcceptStream over whichever connection it
// opened them on, whichever side made that connection.
func TestStreamsArriveOverEveryConnection(t *testing.T) {
	aKey, _ := GenerateKeypair()
	bKey, _ := GenerateKeypair()
	bSigner := NewSigner([32]byte{81})
	roster := openTestRoster(t, testNetwork, MemoryRosterStore())
	grantTest(t, roster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: testSigner.Public(), Noise: aKey.Public, Name: "A"})
	grantTest(t, roster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: bSigner.Public(), Noise: bKey.Public, Name: "B"})
	member, _ := GenerateKeypair()
	grantTest(t, roster, testSigner, Grant{Kind: GrantMember, Noise: member.Public, Name: "Phone", Expires: rosterNow.Add(time.Hour)})
	a, aURL := peerTestNetwork(t, Config{App: testApp, Network: testNetwork, Keypair: aKey, Signer: testSigner, Roster: roster, Limits: DefaultLimits()})
	b, _ := peerTestNetwork(t, Config{App: testApp, Network: testNetwork, Keypair: bKey, Signer: bSigner, Roster: roster, Limits: DefaultLimits()})
	phone, _ := peerTestNetwork(t, Config{App: testApp, Network: testNetwork, Keypair: member, Roster: roster, Limits: DefaultLimits()})
	for _, dialer := range []*Network{b, phone} {
		if _, err := dialer.dial(testCtx(t), aURL, aKey.Public); err != nil {
			t.Fatal(err)
		}
		// A reaches the dialer over the connection the dialer made.
		key := dialer.cfg.Keypair.Public
		var st *Stream
		var err error
		waitRoster(t, func() bool {
			st, err = a.OpenStream(testCtx(t), key)
			return err == nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Write([]byte("hi")); err != nil {
			t.Fatal(err)
		}
		got, err := dialer.AcceptStream(testCtx(t))
		if err != nil {
			t.Fatal(err)
		}
		if got.Peer().Key != aKey.Public {
			t.Fatalf("stream from %v, want A", got.Peer().Name)
		}
		if _, err := io.ReadFull(got, make([]byte, 2)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAcceptStreamTakesPeersInTurn(t *testing.T) {
	b := newInbox(2, 3)
	one, two := Key{1}, Key{2}
	for i, k := range []Key{one, one, one, two} {
		// The third from one is past its share; two still gets its own.
		if ok, want := b.push(&Stream{peer: Peer{Key: k}}), i != 2; ok != want {
			t.Fatalf("push %d = %v, want %v", i, ok, want)
		}
	}
	if b.push(&Stream{peer: Peer{Key: Key{3}}}) {
		t.Fatal("pushed past the bound for all peers")
	}
	var order []Key
	for {
		st, ok, err := b.pop()
		if err != nil || !ok {
			break
		}
		order = append(order, st.peer.Key)
	}
	if want := []Key{one, two, one}; !slices.Equal(order, want) {
		t.Fatalf("order %v, want %v", order, want)
	}
}

// acceptFrom accepts n's connections until one with the device key,
// skipping those n made to other owner Nodes.
func acceptFrom(ctx context.Context, n *Network, key Key) (*Conn, error) {
	for {
		c, err := n.acceptConn(ctx)
		if err != nil || c.Peer().Key == key {
			return c, err
		}
	}
}
