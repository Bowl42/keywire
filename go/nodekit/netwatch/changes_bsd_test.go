//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package netwatch

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRouteChanged(t *testing.T) {
	message := func(kind byte) []byte {
		b := []byte{0, 0, unix.RTM_VERSION, kind}
		binary.NativeEndian.PutUint16(b[:2], uint16(len(b)))
		return b
	}
	for _, kind := range []byte{unix.RTM_NEWADDR, unix.RTM_DELADDR, unix.RTM_IFINFO, unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE} {
		if !routeChanged(message(kind)) {
			t.Errorf("ignored routing message type %d", kind)
		}
	}
	if !routeChanged(append(message(unix.RTM_GET), message(unix.RTM_NEWADDR)...)) {
		t.Fatal("ignored a change after another message")
	}
	truncated := message(unix.RTM_NEWADDR)
	binary.NativeEndian.PutUint16(truncated[:2], 8)
	tooShort := message(unix.RTM_NEWADDR)
	binary.NativeEndian.PutUint16(tooShort[:2], 3)
	for _, b := range [][]byte{nil, {4, 0, unix.RTM_VERSION}, truncated, tooShort, message(unix.RTM_GET)} {
		if routeChanged(b) {
			t.Errorf("signalled for %v", b)
		}
	}
}
