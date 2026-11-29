//go:build !linux && !windows && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package portmap

import (
	"errors"
	"net/netip"
)

// Gateway is not implemented on this platform.
func Gateway() (netip.Addr, error) {
	return netip.Addr{}, errors.New("portmap: default gateway lookup is not supported on this platform")
}
