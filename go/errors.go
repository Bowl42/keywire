package keywire

import (
	"errors"
	"fmt"

	"github.com/openvandra/keywire/go/internal/guest"
	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"github.com/openvandra/keywire/go/internal/wspath"
)

// The errors callers act on. Errors that add context wrap one of these, so
// match them with errors.Is.
var (
	// ErrClosed is the error of every call on a Network after Close.
	ErrClosed = errors.New("keywire: network closed")
	// ErrSelf refuses a call that names this device's own key.
	ErrSelf = errors.New("keywire: the key is this device's own")
	// ErrNotAdmitted is the answer for a key or Node id that names no
	// device the Network admits now, neither an owner (not in conflict) nor
	// a member, by this device's roster or a forwarding Node's.
	ErrNotAdmitted = errors.New("keywire: not admitted to the Network")
	// ErrConflictedNode is the answer for a Node id two owners claim:
	// neither is admitted until one is removed.
	ErrConflictedNode = errors.New("keywire: the Node is in conflict")
	// ErrUnreachable reports a device no path reaches now: a member no
	// Node this device is connected to holds a connection to, a guest that
	// is not connected, or a Node whose endpoints, forwarding Nodes and
	// relays all failed or are offline. Trying again later may succeed.
	ErrUnreachable = errors.New("keywire: unreachable")
	// ErrBusy reports a device or relay at one of its limits, such as
	// another device redeeming the same invite, or a relay forwarding as
	// much as it takes to that Node. Trying again later may succeed.
	ErrBusy = errors.New("keywire: busy")
	// ErrRefused reports a peer, Node or relay that declined: a share,
	// invite or forward it does not take, or a call the connection does not
	// allow, such as a roster sync with a guest. Trying again will not
	// succeed.
	ErrRefused = errors.New("keywire: refused")
	// ErrInvalidToken reports a share or invite token that does not verify,
	// or arguments that make none.
	ErrInvalidToken = guest.ErrToken
	// ErrShareEnded is a Node's answer to a guest presenting a share token
	// it signed for that guest, once the share has ended.
	ErrShareEnded = errors.New("keywire: share ended")
	// ErrNotExtension is Conn.OpenExtensionStream's error for a service no
	// extension of the connection's Network claims, or a connection
	// extensions do not run on; and Conn.AcceptExtensionStream's on a
	// connection other than a guest's to a Node, with a share.
	ErrNotExtension = errors.New("keywire: no extension serves that service on this connection")
	// ErrIncompatibleVersion is a dial's error when the server closed the
	// WebSocket with StatusIncompatible: it speaks another keywire version.
	// Trying again will not succeed until one side runs the other's.
	ErrIncompatibleVersion = wspath.ErrIncompatibleVersion
	// ErrWriteClosed is Stream.Write's error once the stream's write side
	// is closed.
	ErrWriteClosed = mux.ErrWriteClosed
	// ErrStreamClosed is Stream.Read's error once Stream.Close has given up
	// reading.
	ErrStreamClosed = mux.ErrStreamClosed
)

// forwardError is the error for a forwarding Node's or a relay's status
// for a forward to target, a key or a Node id: one of ErrNotAdmitted,
// ErrUnreachable, ErrBusy or ErrRefused, or nil for OK.
func forwardError(status byte, target fmt.Stringer) error {
	var err error
	switch wirepb.ForwardStatus(status) {
	case wirepb.ForwardStatus_FORWARD_STATUS_OK:
		return nil
	case wirepb.ForwardStatus_FORWARD_STATUS_NOT_ADMITTED:
		err = ErrNotAdmitted
	case wirepb.ForwardStatus_FORWARD_STATUS_UNREACHABLE:
		err = ErrUnreachable
	case wirepb.ForwardStatus_FORWARD_STATUS_BUSY:
		err = ErrBusy
	case wirepb.ForwardStatus_FORWARD_STATUS_REFUSED:
		err = ErrRefused
	default:
		return fmt.Errorf("keywire: forwarding to %s: unknown status %d", target, status)
	}
	return fmt.Errorf("%w: forwarding to %s", err, target)
}
