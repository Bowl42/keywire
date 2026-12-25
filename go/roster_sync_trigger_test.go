package keywire

import (
	"net"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
)

func TestRosterSyncPeriodicOwners(t *testing.T) {
	for _, owner := range []bool{true, false} {
		t.Run(map[bool]string{true: "owners", false: "member"}[owner], func(t *testing.T) {
			a, b := net.Pipe()
			local, remote := connPaths(t, testCtx(t), newFramedStream(a), newFramedStream(b))
			key, _ := GenerateKeypair()
			r := networkRoster(t, testNetwork)
			if owner {
				grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: testSigner.Public(), Noise: key.Public, Name: "Local"})
			} else {
				admitKey(t, r, key.Public)
			}
			second := NewSigner([32]byte{43})
			grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: second.Public(), Noise: local.Peer().Key, Name: "Remote"})
			n, err := New(Config{App: testApp, Network: testNetwork, Keypair: key, Roster: r, Limits: DefaultLimits()})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = n.Close() }()
			n.syncInterval = 10 * time.Millisecond
			local.sync = newRosterSync(r)
			local.registerService(1, local.sync.serve)
			peerRoster := networkRoster(t, testNetwork)
			if _, err := peerRoster.Apply(r.Records()); err != nil {
				t.Fatal(err)
			}
			peerSync := newRosterSync(peerRoster)
			requests := make(chan struct{}, 1)
			remote.registerService(1, func(st *mux.Stream) {
				select {
				case requests <- struct{}{}:
				default:
				}
				peerSync.serve(st)
			})
			// An accepted connection has no initial exchange or change to push.
			n.track(local, true)
			if owner {
				select {
				case <-requests:
				case <-testCtx(t).Done():
					t.Fatal("owners did not run a periodic exchange")
				}
			} else {
				select {
				case <-requests:
					t.Fatal("member connection ran a periodic exchange")
				case <-time.After(4 * n.syncInterval):
				}
			}
		})
	}
}
