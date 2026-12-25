package keywire

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
)

func TestSyncRosterWaitsForFullExchange(t *testing.T) {
	networks := syncNetworks(t)
	local, _ := syncLink(t, networks[0], networks[1])
	for i := 0; i < 125; i++ {
		admitKey(t, networks[1].cfg.Roster, Key{byte(i), 3})
	}
	if err := local.syncRoster(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(networks[0].cfg.Roster.Records(), networks[1].cfg.Roster.Records()) {
		t.Fatal("returned before all records were pulled")
	}
	if !networks[0].Connected(networks[1].cfg.Keypair.Public) {
		t.Fatal("connected peer not online")
	}
	if err := local.Close(); err != nil {
		t.Fatal(err)
	}
	if networks[0].Connected(networks[1].cfg.Keypair.Public) {
		t.Fatal("closed peer online")
	}
}

func TestSyncRosterCancellation(t *testing.T) {
	local, remote, _ := rawSyncPair(t)
	local.sync = newRosterSync(networkRoster(t, testNetwork))
	opened := make(chan struct{}, 1)
	remote.registerService(1, func(*mux.Stream) { opened <- struct{}{} })
	ctx, cancel := context.WithCancel(testCtx(t))
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- local.syncRoster(ctx) }()
	select {
	case <-opened:
	case <-testCtx(t).Done():
		t.Fatal("sync did not open")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel: %v", err)
		}
	case <-testCtx(t).Done():
		t.Fatal("sync did not cancel")
	}
	if len(local.sync.slots) != 0 {
		t.Fatal("canceled sync retained slot")
	}
}

func TestSyncRosterSlotWaitIsBounded(t *testing.T) {
	c := &Conn{sync: newRosterSync(networkRoster(t, testNetwork))}
	c.sync.slots <- struct{}{}
	c.sync.slots <- struct{}{}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	if err := c.syncRoster(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("slot wait: %v", err)
	}
}
