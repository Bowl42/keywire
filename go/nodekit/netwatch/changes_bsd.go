//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package netwatch

import (
	"context"
	"encoding/binary"

	"golang.org/x/sys/unix"
)

func changes(ctx context.Context) (<-chan struct{}, error) {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	return watchSocket(ctx, fd, routeChanged)
}

// routeChanged reports whether routing messages tell of a change to
// addresses, interfaces or routes.
func routeChanged(messages []byte) bool {
	for len(messages) >= 4 {
		size := int(binary.NativeEndian.Uint16(messages[:2]))
		if size < 4 || size > len(messages) {
			return false
		}
		switch messages[3] {
		case unix.RTM_NEWADDR, unix.RTM_DELADDR, unix.RTM_IFINFO, unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE:
			return true
		}
		messages = messages[size:]
	}
	return false
}
