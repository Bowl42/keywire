//go:build keywire_interop

package keywire

import "context"

// InteropRTCUpgrade invokes the Network's normal service-7 upgrade.
func (n *Network) InteropRTCUpgrade(ctx context.Context, remote Key) error {
	carrier := n.primary(remote)
	if carrier == nil {
		return ErrUnreachable
	}
	_, err := n.dialRTC(ctx, carrier)
	return err
}

// InteropPrimaryRTC reports whether the Network's selected path is WebRTC.
func (n *Network) InteropPrimaryRTC(remote Key) bool {
	conn := n.primary(remote)
	return conn != nil && conn.rtc
}
