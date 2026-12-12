package state

import (
	"errors"
	"testing"

	keywire "github.com/Bowl42/keywire/go"
)

func TestForConnectedPeerNeverDials(t *testing.T) {
	w := newWorld(t)
	owner, member := w.owner("Destination"), w.member("Caller")
	node := w.start(owner, queryNode(t, echo{}), keywire.Config{Passive: true})
	caller := w.start(member, openState(t, Options{}), keywire.Config{Passive: true})
	must(w.roster.Grant(w.signerOf(owner), keywire.Grant{Kind: keywire.GrantNode, Name: "Destination", Endpoints: []string{node.url}}))
	cl, err := NewClient(ForConnectedPeer(caller.net, owner.Public), ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := testCtx(t)
	absent := func() {
		t.Helper()
		if _, err := cl.Query(ctx, "echo", nil); !errors.Is(err, keywire.ErrUnreachable) || caller.net.Connected(owner.Public) {
			t.Fatalf("absent peer: %v", err)
		}
	}
	absent()
	connect(t, caller, node)
	if got, err := cl.Query(ctx, "echo", []byte("ab")); err != nil || string(got) != "ba" {
		t.Fatalf("existing connection: %q %v", got, err)
	}
	c, ok := caller.st.connTo(owner.Public)
	if !ok {
		t.Fatal("missing connection")
	}
	_ = c.Close()
	<-c.Done()
	absent()
	// Control: the advertised endpoint really can be dialed.
	ordinary, err := NewClient(ForPeer(caller.net, owner.Public), ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ordinary.Query(ctx, "echo", []byte("cd")); err != nil || string(got) != "dc" {
		t.Fatalf("ordinary dial: %q %v", got, err)
	}
}
