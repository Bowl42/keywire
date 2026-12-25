package groupnet

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

// A peer that does not take its messages costs the sender a bounded
// queue: Send never blocks, and past the bound it drops; another peer's
// messages still go out.
func TestStuckPeerIsBounded(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan struct{})
	var mu sync.Mutex
	got := map[uint64]int{}
	s := newSender(ctx, func(ctx context.Context, to uint64, batch [][]byte) error {
		if !check(batch) {
			t.Errorf("a batch the receiver refuses: %d messages", len(batch))
		}
		if to == 1 {
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		mu.Lock()
		got[to] += len(batch)
		mu.Unlock()
		return nil
	}, func(f func()) { go f() })
	done := make(chan struct{})
	go func() {
		for range 10 * consensus.QueuePerPeer {
			s.Send(1, []byte("m"))
		}
		s.Send(2, make([]byte, maxMessage))
		s.Send(2, make([]byte, maxMessage+1))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Send blocked on a stuck peer")
	}
	count := func() (int, int) {
		mu.Lock()
		defer mu.Unlock()
		return got[1], got[2]
	}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if _, two := count(); two == 1 {
			break
		}
	}
	if _, two := count(); two != 1 {
		t.Fatal("a stuck peer held up another")
	}
	close(release)
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if one, two := count(); one > consensus.QueuePerPeer && two == 1 {
			break
		}
	}
	time.Sleep(100 * time.Millisecond)
	// One batch in flight when it stuck, and the bounded queue after it.
	if one, two := count(); one > 2*consensus.QueuePerPeer || one < consensus.QueuePerPeer || two != 1 {
		t.Fatalf("delivered %d to the stuck peer, %d to the other", one, two)
	}
}

// A batch out of bounds is refused before any message is handed on.
func TestCheckRefusesBatchesOutOfBounds(t *testing.T) {
	for name, b := range map[string][][]byte{
		"empty":           nil,
		"empty message":   {{}},
		"message too big": {make([]byte, maxMessage+1)},
		"too many":        make([][]byte, maxCount+1),
		"too many bytes":  {make([]byte, maxMessage), make([]byte, maxBatch-maxMessage+1)},
	} {
		if name == "too many" {
			for i := range b {
				b[i] = []byte("m")
			}
		}
		if check(b) {
			t.Errorf("%s: accepted", name)
		}
	}
}
