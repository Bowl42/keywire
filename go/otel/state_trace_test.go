package otel

import (
	"context"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/state"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type traceGuest struct{}

func (traceGuest) Admit([16]byte, keywire.Grantee) ([]byte, time.Time, bool) {
	return []byte("grant"), time.Time{}, true
}
func (traceGuest) Accept(context.Context, keywire.AcceptRequest) ([]byte, error) {
	return nil, errors.New("refused")
}

func TestStateTraceEndToEnd(t *testing.T) {
	for _, guest := range []bool{false, true} {
		name := "member"
		if guest {
			name = "guest"
		}
		t.Run(name, func(t *testing.T) {
			f := setup(t, WithPropagation(true))
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			signer := keywire.NewSigner([32]byte{42})
			network := keywire.GenesisNetwork(signer.Public())
			roster, err := keywire.OpenRoster(network, keywire.MemoryRosterStore(), time.Now)
			if err != nil {
				t.Fatal(err)
			}
			owner, _ := keywire.GenerateKeypair()
			member, _ := keywire.GenerateKeypair()
			if err = roster.Grant(signer, keywire.Grant{Kind: keywire.GrantOwnerAdd, Signing: signer.Public(), Noise: owner.Public, Node: keywire.NodeID{1}, Name: "Node"}); err != nil {
				t.Fatal(err)
			}
			if err = roster.Grant(signer, keywire.Grant{Kind: keywire.GrantMember, Noise: member.Public, Name: "Member", Expires: time.Now().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			store, _ := state.NewMemStore(state.MemLimits{})
			s, err := state.Open(ctx, state.Options{Store: store, Observer: f.o})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			access := state.Members
			if guest {
				access = state.Guests
			}
			if err = s.Handle("run", func(context.Context, state.Call) error { return nil }, access); err != nil {
				t.Fatal(err)
			}
			secret := filepath.Join(t.TempDir(), "loopback-secret")
			n, err := keywire.New(keywire.Config{App: "test", Network: network, Keypair: owner, Roster: roster, Signer: signer, Extensions: []keywire.Extension{s.Extension()}, LoopbackSecretFile: secret, Guests: traceGuest{}, GuestRosters: keywire.MemoryGuestRosterStore()})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = n.Close() }()
			server := httptest.NewServer(n)
			defer server.Close()
			url := "ws" + strings.TrimPrefix(server.URL, "http")
			var opener state.Opener
			if guest {
				share, e := n.SignShare([16]byte{1}, keywire.Grantee{ID: [32]byte(member.Public), Anonymous: true}, []byte("grant"), time.Time{})
				if e != nil {
					t.Fatal(e)
				}
				c, e := keywire.DialAnonymous(ctx, "test", url, network, owner.Public, member, share)
				if e != nil {
					t.Fatal(e)
				}
				defer func() { _ = c.Close() }()
				opener = c
			} else {
				clientStore, _ := state.NewMemStore(state.MemLimits{})
				clientState, e := state.Open(ctx, state.Options{Store: clientStore})
				if e != nil {
					t.Fatal(e)
				}
				defer func() { _ = clientState.Close() }()
				clientNet, e := keywire.New(keywire.Config{Extensions: []keywire.Extension{clientState.Extension()}, App: "test", Network: network, Keypair: member, Roster: roster, LoopbackSecretFile: secret})
				if e != nil {
					t.Fatal(e)
				}
				defer func() { _ = clientNet.Close() }()
				if e = clientNet.Connect(ctx, url, owner.Public); e != nil {
					t.Fatal(e)
				}
				opener = state.ForPeer(clientNet, owner.Public)
			}
			cl, err := state.NewClient(opener, state.ClientOptions{Observer: f.o})
			if err != nil {
				t.Fatal(err)
			}
			if err = cl.Command(ctx, [16]byte{1}, "run", nil); err != nil {
				t.Fatal(err)
			}
			var request, serve, handler tracetest.SpanStub
			deadline := time.Now().Add(time.Second)
			for {
				for _, span := range f.exporter.GetSpans() {
					switch span.Name {
					case "state.request":
						request = span
					case "state.serve":
						serve = span
					case "state.handler":
						handler = span
					}
				}
				if serve.SpanContext.IsValid() && request.SpanContext.IsValid() && handler.SpanContext.IsValid() {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("missing spans")
				}
				time.Sleep(time.Millisecond)
			}
			if guest {
				if serve.Parent.IsValid() {
					t.Fatal("guest became a parent")
				}
				if len(serve.Links) != 1 || serve.Links[0].SpanContext.SpanID() != request.SpanContext.SpanID() {
					t.Fatal("guest trace not linked")
				}
			} else if serve.Parent.SpanID() != request.SpanContext.SpanID() || serve.SpanContext.TraceID() != request.SpanContext.TraceID() {
				t.Fatal("server not parented to client")
			}
			if handler.SpanContext.TraceID() != serve.SpanContext.TraceID() {
				t.Fatal("handler outside server trace")
			}
			// The handler descends through state.update and state.serve,
			// rather than merely sharing a trace id with the request.
			parent := handler.Parent.SpanID()
			spans := f.exporter.GetSpans()
			for steps := 0; steps < len(spans) && parent != serve.SpanContext.SpanID(); steps++ {
				found := false
				for _, span := range spans {
					if span.SpanContext.SpanID() == parent {
						parent = span.Parent.SpanID()
						found = true
						break
					}
				}
				if !found {
					break
				}
			}
			if parent != serve.SpanContext.SpanID() {
				t.Fatal("handler does not descend from server span")
			}

		})
	}
}
