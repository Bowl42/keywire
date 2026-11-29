//go:build darwin || dragonfly || freebsd || netbsd || openbsd || linux

package netwatch

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// watchSocket reads fd, a routing socket, signalling the messages changed
// reports as changes. A full socket buffer, which drops messages, counts
// as one.
func watchSocket(ctx context.Context, fd int, changed func([]byte) bool) (<-chan struct{}, error) {
	unix.CloseOnExec(fd)
	// A nonblocking os.File uses the runtime poller, so Close wakes a Read.
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	socket := os.NewFile(uintptr(fd), "netwatch")
	out := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
		case <-done:
		}
		_ = socket.Close()
	}()
	go func() {
		defer close(out)
		defer close(done)
		var buffer [64 << 10]byte
		for ctx.Err() == nil {
			n, err := socket.Read(buffer[:])
			if errors.Is(err, unix.EINTR) {
				continue
			}
			overflow := errors.Is(err, unix.ENOBUFS)
			if err != nil && !overflow {
				return
			}
			if overflow || changed(buffer[:n]) {
				select {
				case out <- struct{}{}:
				default:
				}
			}
		}
	}()
	return out, nil
}
