//go:build darwin || dragonfly || freebsd || netbsd || openbsd || linux

package netwatch

import (
	"context"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSocketChangesCoalesceWithoutBlocking(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fds[1]) }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	read := make(chan struct{}, 10)
	out, err := watchSocket(ctx, fds[0], func([]byte) bool { read <- struct{}{}; return true })
	if err != nil {
		t.Fatal(err)
	}
	for range 10 {
		if _, err := unix.Write(fds[1], []byte{1}); err != nil {
			t.Fatal(err)
		}
	}
	timeout := time.After(5 * time.Second)
	for range 10 {
		select {
		case <-read:
		case <-timeout:
			t.Fatal("unread changes blocked the reader")
		}
	}
	if len(out) != 1 {
		t.Fatalf("buffered changes = %d, want 1", len(out))
	}
	cancel()
	for {
		select {
		case _, ok := <-out:
			if !ok {
				return
			}
		case <-timeout:
			t.Fatal("the reader did not stop with its context")
		}
	}
}
