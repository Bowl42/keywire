//go:build darwin || linux || windows

package netwatch

import (
	"context"
	"testing"
	"time"
)

func TestChangesCloseWithTheirContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	out, err := Changes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cap(out) != 1 {
		t.Fatalf("capacity %d, want 1", cap(out))
	}
	cancel()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case _, ok := <-out:
			if !ok {
				return
			}
		case <-timeout:
			t.Fatal("not closed after its context ended")
		}
	}
}
