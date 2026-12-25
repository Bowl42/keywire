package keywire

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
)

func TestRelayHintsExchangeOverAuthenticatedService(t *testing.T) {
	f := newForwardFixture(t, nil)
	urls := []string{"wss://one.example/", "wss://two.example/", "wss://three.example/", "wss://four.example/", "wss://five.example/"}
	cfg := f.b.net.cfg
	cfg.Relays = func() []string { return urls }
	cfg.relayDial = func(context.Context, string) (*Conn, error) { return nil, errors.New("synthetic offline relay") }
	owner, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close() }()
	server := httptest.NewServer(owner)
	defer server.Close()
	c, err := f.client.net.dial(testCtx(t), "ws"+strings.TrimPrefix(server.URL, "http"), f.b.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	target := Owner{NoiseKey: f.b.kp.Public, Relays: []string{"wss://signed.example/"}}
	waitRoster(t, func() bool { return len(f.client.net.ownerRelays(target)) == 6 })
	if got := f.client.net.ownerRelays(target); !slices.Equal(got, append([]string{"wss://signed.example/"}, urls...)) {
		t.Fatalf("merged relays: %v", got)
	}
	f.client.net.hints.mu.Lock()
	h := f.client.net.hints.owners[f.b.kp.Public]
	h.Expires = time.Now().Add(-time.Second).Unix()
	f.client.net.hints.owners[f.b.kp.Public] = h
	f.client.net.hints.mu.Unlock()
	if got := f.client.net.ownerRelays(target); !slices.Equal(got, target.Relays) {
		t.Fatalf("expired hint displaced signed relays: %v", got)
	}
}

func TestRelayHintsRejectUntrustedAndOversizedLists(t *testing.T) {
	f := newForwardFixture(t, nil)
	valid := relayHint{URLs: []string{"wss://relay.example/"}, TTL: 60}
	if err := f.a.net.receiveRelayHint(f.requester, valid); err == nil {
		t.Fatal("member advertised owner relays")
	}
	for _, hint := range []relayHint{
		{URLs: relayTestURLs(MaxRelays + 1), TTL: valid.TTL},
		{URLs: []string{"wss://relay.example/", "wss://relay.example/"}, TTL: valid.TTL},
		{URLs: valid.URLs, TTL: -1},
		{URLs: valid.URLs, TTL: 3600},
	} {
		if err := f.a.net.receiveRelayHint(f.ab, hint); err == nil {
			t.Fatal("invalid hint accepted")
		}
	}
	var frame [4]byte
	binary.BigEndian.PutUint32(frame[:], maxRelayHintBytes+1)
	if _, err := readRelayHint(bytes.NewReader(frame[:])); err == nil {
		t.Fatal("oversized frame accepted")
	}
}

func TestRelayHintRefreshRetriesAfterServiceFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newForwardFixture(t, nil)
		synctest.Wait()
		// The initial refusal ends refresh on that connection. A reconnect retries.
		var calls atomic.Int32
		f.requester.registerService(9, func(st *mux.Stream) {
			if calls.Add(1) == 2 {
				st.Reset(CodeCancel)
				return
			}
			go func() {
				if _, err := readRelayHint(st); err != nil {
					st.Reset(CodeCancel)
					return
				}
				if err := writeRelayHint(st, relayHint{URLs: []string{"wss://learned.example/"}, TTL: 60}); err != nil {
					st.Reset(CodeCancel)
					return
				}
				_ = st.CloseWrite()
				_, _ = io.Copy(io.Discard, st)
			}()
		})
		f.client.net.refreshRelayHints(f.via)
		synctest.Wait()
		if urls := f.client.net.ownerRelays(Owner{NoiseKey: f.a.kp.Public}); !slices.Equal(urls, []string{"wss://learned.example/"}) {
			t.Fatalf("refresh stopped after failure: %v", urls)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if calls.Load() != 2 {
			t.Fatalf("refresh calls: %d", calls.Load())
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if calls.Load() != 3 {
			t.Fatalf("failed refresh did not retry after success: %d", calls.Load())
		}
	})
}

func TestManyRelaysBoundSTUNFanout(t *testing.T) {
	relays := make([]string, MaxRelays)
	others := make([]string, 8)
	for i := range relays {
		relays[i] = fmt.Sprintf("wss://relay-%d.example/", i)
	}
	for i := range others {
		others[i] = fmt.Sprintf("stun-%d.example:3478", i)
	}
	if got := stunAddrs(relays, others); len(got) != 8 {
		t.Fatalf("STUN fan-out: %d", len(got))
	}
}

func relayTestURLs(count int) []string {
	urls := make([]string, count)
	for i := range urls {
		urls[i] = fmt.Sprintf("wss://relay-%d.example/", i)
	}
	return urls
}

func TestRelayRegistrationQueueDoesNotBlockPeerDials(t *testing.T) {
	f := newForwardFixture(t, nil)
	n := f.client.net
	started := make(chan struct{}, 4)
	n.cfg.relayDial = func(ctx context.Context, url string) (*Conn, error) {
		if url == "wss://relay-4.example/" {
			return f.via, nil
		}
		started <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	n.relays.mu.Lock()
	for _, url := range relayTestURLs(5) {
		e := &relayEntry{state: RelayState{URL: url}}
		n.relays.entries[url] = e
		n.startRelayLocked(e, false)
	}
	n.relays.mu.Unlock()
	for range 4 {
		<-started
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	c, release, err := n.acquireRelay(ctx, "wss://relay-4.example/")
	if err != nil {
		t.Fatal(err)
	}
	release()
	if c != f.via {
		t.Fatal("wrong relay connection")
	}
}

func TestGuestsCannotOpenRelayHintsService(t *testing.T) {
	f := newGuestFixtureServing(t, time.Now(), nil)
	c, _, err := guestConnect(t, f, f.token(t, TokenShare))
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.openServiceStream(testCtx(t), 9)
	if err != nil {
		t.Fatal(err)
	}
	requireRefused(t, st, "guest relay hints")
}

func TestRelayHintCacheBoundsAndRevokedOwnerEviction(t *testing.T) {
	f := newForwardFixture(t, nil)
	n := f.client.net
	r := n.cfg.Roster
	for i := range 29 {
		signer := NewSigner([32]byte{byte(i + 150)})
		key := Key{byte(i + 150)}
		grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: key, Name: "Synthetic"})
	}
	for _, owner := range r.Owners() {
		c := &Conn{net: n, peer: Peer{Key: owner.NoiseKey, Role: RoleOwner}}
		if err := n.receiveRelayHint(c, relayHint{URLs: []string{"wss://relay.example/"}, TTL: 600}); err != nil {
			t.Fatal(err)
		}
	}
	if len(n.hints.owners) != 32 {
		t.Fatalf("cache size: %d", len(n.hints.owners))
	}
	signer := NewSigner([32]byte{240})
	if err := r.Grant(testSigner, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: Key{240}, Name: "Overflow"}); err == nil {
		t.Fatal("33rd owner admitted")
	}
	grantTest(t, r, testSigner, Grant{Kind: GrantRevoke, Noise: f.b.kp.Public})
	if err := n.receiveRelayHint(&Conn{net: n, peer: Peer{Key: f.a.kp.Public, Role: RoleOwner}}, relayHint{URLs: []string{}, TTL: 60}); err != nil {
		t.Fatal(err)
	}
	if _, ok := n.hints.owners[f.b.kp.Public]; ok {
		t.Fatal("revoked owner retained")
	}
}

func TestDialPeerUsesRelaysLearnedOverHintService(t *testing.T) {
	f := newForwardFixture(t, nil)
	r := relayTestServer(t, RelayConfig{})
	cfg := f.b.net.cfg
	cfg.Relays = func() []string { return []string{"wss://hinted.example/"} }
	cfg.relayDial = func(context.Context, string) (*Conn, error) { return nil, errors.New("offline") }
	target, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = target.Close() }()
	relayTestConnect(t, r, target)
	server := httptest.NewServer(target)
	defer server.Close()
	c, err := f.client.net.dial(testCtx(t), "ws"+strings.TrimPrefix(server.URL, "http"), f.b.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	waitRoster(t, func() bool { return len(f.client.net.ownerRelays(Owner{NoiseKey: f.b.kp.Public})) == 1 })
	_ = c.Close()
	_ = f.via.Close()
	f.client.net.cfg.relayDial = func(ctx context.Context, url string) (*Conn, error) {
		if url != "wss://hinted.example/" {
			return nil, errors.New("unexpected relay")
		}
		via, _ := relayTestConnect(t, r, f.client.net)
		return via, nil
	}
	got, err := f.client.net.dialPeer(f.b.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = got.Close() }()
	if got.Peer().Key != f.b.kp.Public {
		t.Fatal("wrong peer")
	}
}

func TestRelayHintsRetryRefusedServiceSlowly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newForwardFixture(t, nil)
		synctest.Wait()
		var calls atomic.Int32
		f.requester.registerService(9, func(st *mux.Stream) { calls.Add(1); f.a.net.serveRelayHints(f.requester, st) })
		// The initial attempt was refused before the service became available.
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if calls.Load() != 0 {
			t.Fatal("refused service retried too soon")
		}
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatalf("refused service did not recover: %d", calls.Load())
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if calls.Load() != 2 {
			t.Fatal("recovered service did not resume normal refresh")
		}

	})
}

func TestRelayCancellationDoesNotBackOffAndNetworkChangePreservesDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newForwardFixture(t, nil)
		n := f.client.net
		n.cfg.relayDial = func(ctx context.Context, _ string) (*Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
		e := &relayEntry{state: RelayState{URL: "wss://cancelled.example/"}}
		n.relays.mu.Lock()
		n.relays.entries[e.state.URL] = e
		n.startRelayLocked(e, false)
		ready := e.ready
		e.cancel()
		n.relays.mu.Unlock()
		<-ready
		n.relays.mu.Lock()
		if !e.next.IsZero() || e.state.LastError != "" {
			t.Fatal("cancellation recorded as relay failure")
		}
		e.next = time.Now().Add(time.Minute)
		e.delay = time.Minute
		n.relays.mu.Unlock()
		n.NetworkChanged()
		n.relays.mu.Lock()
		defer n.relays.mu.Unlock()
		if !e.next.Equal(time.Now().Add(time.Second)) || e.delay != time.Minute {
			t.Fatal("network change lost relay backoff")
		}
	})
}

func TestNetworkChangesPreserveDisplacedBackoff(t *testing.T) {
	f := newForwardFixture(t, nil)
	n := f.client.net
	next := time.Now().Add(5 * time.Minute)
	e := &relayEntry{state: RelayState{URL: "wss://displaced.example/"}, displaced: true, next: next, delay: 5 * time.Minute, refs: 1}
	n.relays.mu.Lock()
	n.relays.entries[e.state.URL] = e
	n.relays.mu.Unlock()
	for range 10 {
		n.NetworkChanged()
	}
	n.relays.mu.Lock()
	defer n.relays.mu.Unlock()
	if e.next != next || e.delay != 5*time.Minute {
		t.Fatal("network changes bypassed displacement backoff")
	}
}
