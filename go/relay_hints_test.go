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

	"github.com/Bowl42/keywire/go/internal/mux"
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
	valid := relayHint{URLs: []string{"wss://relay.example/"}, Expires: time.Now().Add(time.Minute).Unix()}
	if err := f.a.net.receiveRelayHint(f.requester, valid); err == nil {
		t.Fatal("member advertised owner relays")
	}
	for _, hint := range []relayHint{
		{URLs: make([]string, MaxRelays+1), Expires: valid.Expires},
		{URLs: []string{"wss://relay.example/", "wss://relay.example/"}, Expires: valid.Expires},
		{URLs: valid.URLs, Expires: time.Now().Add(-time.Second).Unix()},
		{URLs: valid.URLs, Expires: time.Now().Add(time.Hour).Unix()},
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
		// The initial attempt was refused by the peer, which served no hints.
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
				if err := writeRelayHint(st, relayHint{URLs: []string{"wss://learned.example/"}, Expires: time.Now().Add(time.Minute).Unix()}); err != nil {
					st.Reset(CodeCancel)
					return
				}
				_ = st.CloseWrite()
				_, _ = io.Copy(io.Discard, st)
			}()
		})
		time.Sleep(time.Second)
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
