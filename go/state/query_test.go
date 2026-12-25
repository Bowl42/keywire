package state

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	keywire "github.com/openvandra/keywire/go"
)

// echo answers with its args reversed, refusing "no", failing "fail",
// answering too much to "big" and holding "wait" until hold is closed.
type echo struct{ hold chan struct{} }

func (e echo) Query(ctx context.Context, peer keywire.Peer, args []byte) ([]byte, error) {
	switch string(args) {
	case "no":
		return nil, &Rejection{Code: "invalid", Message: "not that"}
	case "fail":
		return nil, context.DeadlineExceeded
	case "big":
		return make([]byte, DefaultLimits().MaxQueryResult+1), nil
	case "wait":
		<-e.hold
	}
	out := bytes.Clone(args)
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

func queryNode(t *testing.T, e echo) *State {
	return nodeWith(t, Options{}, func(s *State) { must(s.HandleQuery("echo", e, Members)) })
}

func TestQueryAnswersOrSaysWhyNot(t *testing.T) {
	p := newPair(t, queryNode(t, echo{}))
	if got, err := p.cl.Query(testCtx(t), "echo", []byte("abc")); err != nil || string(got) != "cba" {
		t.Fatalf("answer %q %v", got, err)
	}
	for _, q := range []struct{ name, args, code string }{
		{"none", "x", "not_found"},
		{"echo", "no", "invalid"},
		{"echo", "fail", "internal"},
		{"echo", "big", "internal"},
		{"echo", string(make([]byte, DefaultLimits().MaxQueryArgs+1)), "too_large"},
	} {
		if _, err := p.cl.Query(testCtx(t), q.name, []byte(q.args)); failureCode(err) != q.code {
			t.Errorf("%s %.8q: %v, want %q", q.name, q.args, err, q.code)
		}
	}
}

func TestQueryAnswersSoManyAtOnce(t *testing.T) {
	e := echo{hold: make(chan struct{})}
	node := queryNode(t, e)
	p := newPair(t, node)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := p.cl.Query(testCtx(t), "echo", []byte("wait"))
			if err == nil && string(got) != "tiaw" {
				err = fmt.Errorf("answer %q", got)
			}
			errs <- err
		}()
	}
	waitFor(t, func() bool { return len(node.querying) == 8 })
	if _, err := p.cl.Query(testCtx(t), "echo", []byte("x")); failureCode(err) != "busy" {
		t.Fatalf("one too many: %v", err)
	}
	close(e.hold)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

// A Client over ForPeer opens each request on the Network's best
// connection to the Node at the time, dialing the Node itself when there
// is none: after its connection ends, the next request reaches the Node
// at its published endpoint. The member's State declares no collections
// and serves only to declare the service.
func TestClientOverPeerFollowsTheNode(t *testing.T) {
	p := newPair(t, queryNode(t, echo{}))
	if err := p.w.roster.Grant(p.w.signerOf(p.node.key), keywire.Grant{Kind: keywire.GrantNode, Name: "Node", Endpoints: []string{p.node.url}}); err != nil {
		t.Fatal(err)
	}
	if got, err := p.cl.Query(testCtx(t), "echo", []byte("ab")); err != nil || string(got) != "ba" {
		t.Fatalf("answer %q %v", got, err)
	}
	c, ok := p.member.st.connTo(p.node.key.Public)
	if !ok {
		t.Fatal("not connected")
	}
	_ = c.Close()
	<-c.Done()
	if got, err := p.cl.Query(testCtx(t), "echo", []byte("cd")); err != nil || string(got) != "dc" {
		t.Fatalf("after its connection ended: %q %v", got, err)
	}
	waitFor(t, func() bool { again, ok := p.member.st.connTo(p.node.key.Public); return ok && again != c })
}

// A Client needs an Opener, and a Network that declares no extension of
// the Client's service opens nothing.
func TestClientNeedsADeclaredService(t *testing.T) {
	if _, err := NewClient(nil, ClientOptions{}); err == nil {
		t.Fatal("a nil Opener")
	}
	p := newPair(t, queryNode(t, echo{}))
	cl, err := NewClient(ForPeer(p.member.net, p.node.key.Public), ClientOptions{Service: 200})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Query(testCtx(t), "echo", []byte("x")); !errors.Is(err, keywire.ErrNotExtension) {
		t.Fatalf("an undeclared service: %v", err)
	}
}
