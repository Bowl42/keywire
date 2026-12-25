package main

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/observe"
	"github.com/openvandra/keywire/go/observe/observetest"
	"github.com/openvandra/keywire/go/state"
)

func TestStateTraceFixture(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(strconv.FormatBool(enabled), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			host := newState(enabled)
			defer func() { _ = host.Close() }()
			store, err := state.NewMemStore(state.MemLimits{})
			if err != nil {
				t.Fatal(err)
			}
			receiver := new(observetest.Recorder)
			clientState, err := state.Open(ctx, state.Options{Store: store, Observer: receiver, Collections: []state.Collection{sharedCollection}})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = clientState.Close() }()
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
			secret := filepath.Join(t.TempDir(), "loopback-secret")
			n, err := keywire.New(keywire.Config{App: "test", Network: network, Keypair: owner, Roster: roster, Signer: signer, Extensions: []keywire.Extension{host.Extension()}, LoopbackSecretFile: secret})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = n.Close() }()
			server := httptest.NewServer(n)
			defer server.Close()
			m, err := keywire.New(keywire.Config{App: "test", Network: network, Keypair: member, Roster: roster, Extensions: []keywire.Extension{clientState.Extension()}, LoopbackSecretFile: secret})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = m.Close() }()
			if err = m.Connect(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), owner.Public); err != nil {
				t.Fatal(err)
			}
			cl, err := state.NewClient(state.ForPeer(m, owner.Public), state.ClientOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if !enabled {
				if _, err = cl.Query(ctx, "trace-syncs", nil); err == nil {
					t.Fatal("trace query enabled by default")
				}
				return
			}
			// A local mutation asks the fixture's own runner to open an exchange.
			if err = host.Update(ctx, func(tx state.Tx) error { return tx.Put("shared", "trace", []byte("value")) }); err != nil {
				t.Fatal(err)
			}
			for {
				b, e := cl.Query(ctx, "trace-syncs", []byte(member.Public.String()))
				if e != nil {
					t.Fatal(e)
				}
				count, e := strconv.ParseUint(string(b), 10, 64)
				if e != nil {
					t.Fatal(e)
				}
				if count > 0 {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("no completed outbound traced sync")
				case <-time.After(5 * time.Millisecond):
				}
			}
			traces := receiver.Extracted()
			if len(traces) == 0 {
				t.Fatal("no trace received")
			}
			for _, tc := range traces {
				if tc.Parent != interopTraceParent || observe.CheckTrace(tc) != nil {
					t.Fatalf("trace %+v", tc)
				}
			}
			if b, e := cl.Query(ctx, "trace-syncs", []byte(strings.Repeat("0", 64))); e != nil || string(b) != "0" {
				t.Fatalf("unrelated peer count %s, %v", b, e)
			}
		})
	}
}
