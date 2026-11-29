package keywire

import (
	"context"
	"testing"
	"time"
)

var waitSecret = []byte("0123456789abcdef0123456789abcdef")

// waitingAnswer stands for a person who never answers: it reports when the
// pairing starts waiting and when its wait ends, then allows it anyway.
func waitingAnswer() (answer func(ctx context.Context) bool, waiting, ended chan struct{}) {
	waiting, ended = make(chan struct{}), make(chan struct{})
	return func(ctx context.Context) bool {
		close(waiting)
		<-ctx.Done()
		close(ended)
		return true
	}, waiting, ended
}

func handshakesSettle(t *testing.T, n *Network) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); len(n.pending) != 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("pairing handshake still running")
		}
	}
}

func TestPairingWaitEndsWhenDialerLeaves(t *testing.T) {
	answer, waiting, ended := waitingAnswer()
	node := newInviterWith(t, waitSecret, DefaultLimits(), answer)
	client := newDevice(t, testNetwork)
	ctx, leave := context.WithCancel(testCtx(t))
	done := make(chan error, 1)
	go func() {
		_, err := client.net.Pair(ctx, node.url, node.kp.Public, waitSecret, PairRequest{Kind: PairDevice, Name: "Phone"}, nil)
		done <- err
	}()
	<-waiting
	leave()
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("pairing still waits for a dialer that left")
	}
	if err := <-done; err == nil {
		t.Fatal("pairing completed after the dialer left")
	}
	handshakesSettle(t, node.net)
	if _, _, ok := node.net.cfg.Roster.Admit(client.kp.Public); ok {
		t.Fatal("dialer that left was admitted")
	}
}

func TestPairingWaitEndsWhenKeepalivesStop(t *testing.T) {
	answer, waiting, ended := waitingAnswer()
	cfg := pairConfig(t)
	// Keepalives every tenth of PairIdle ride out a runner that stalls for
	// most of it.
	cfg.Limits.PairIdle = 600 * time.Millisecond
	cfg.Approve = func(ctx context.Context, _ Pairing) Approval { return Approval{Allow: answer(ctx)} }
	local, _ := GenerateKeypair()
	payload, _ := marshalPairRequest(PairRequest{Kind: PairDevice, Name: "Phone"})
	path, _, result := rawPairWaiting(t, cfg, local, payload)
	<-waiting
	stop := keepPairing(testCtx(t), path, cfg.Limits.PairIdle/10)
	select {
	case <-ended:
		t.Fatal("pairing ended while its dialer kept it alive")
	case <-time.After(3 * cfg.Limits.PairIdle):
	}
	stop()
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("pairing still waits for a silent dialer")
	}
	if got := <-result; got.err == nil {
		t.Fatal("silent dialer paired")
	}
	if _, _, ok := cfg.Roster.Admit(local.Public); ok {
		t.Fatal("silent dialer was admitted")
	}
}

func TestPairingAllowedAfterLongWait(t *testing.T) {
	// The dialer's keepalives, every third of PairIdle, leave a slow runner
	// 400ms to stall in.
	short := func(l *Limits) { l.PairIdle = 600 * time.Millisecond }
	limits := DefaultLimits()
	short(&limits)
	node := newInviterWith(t, waitSecret, limits, func(ctx context.Context) bool {
		select {
		case <-time.After(3 * limits.PairIdle):
			return true
		case <-ctx.Done():
			return false
		}
	})
	client := newDevice(t, testNetwork, short)
	if _, err := client.net.Pair(testCtx(t), node.url, node.kp.Public, waitSecret, PairRequest{Kind: PairDevice, Name: "Phone"}, nil); err != nil {
		t.Fatal(err)
	}
	c := pairedConn(t, client.net, node.kp.Public)
	accepted, err := node.net.acceptConn(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	echo(t, c, accepted)
	handshakesSettle(t, node.net)
}
