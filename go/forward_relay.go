package keywire

import (
	"context"
	"io"

	"github.com/Bowl42/keywire/go/internal/mux"
	"github.com/Bowl42/keywire/go/internal/wirepb"
)

// directNode is the connection new streams to the owner Node target open
// on, if it is a direct one that has not gone silent.
func (n *Network) directNode(target Key) *Conn {
	c := n.primary(target)
	if c == nil || c.peer.Forwarded || silent(c) {
		return nil
	}
	return c
}

// carrier is the connection to key that forwards to or from it take: of
// those no Node forwarded, neither going away nor silent, the best path,
// and of equal paths the newest. Nil if there is none.
func (n *Network) carrier(key Key) *Conn {
	n.mu.Lock()
	defer n.mu.Unlock()
	var best *Conn
	for c := range n.conns {
		if c.peer.Key != key || nodeForwarded(c.peer) || !n.peerConnLocked(c) || c.sess.GoingAway() || silent(c) {
			continue
		}
		if best == nil || pathClass(c) > pathClass(best) || pathClass(c) == pathClass(best) && c.order > best.order {
			best = c
		}
	}
	return best
}

func (n *Network) serveForward(requester *Conn, st *mux.Stream) {
	ctx, cancel := context.WithTimeout(context.Background(), serviceTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { st.Reset(CodeCancel) })
	defer stop()
	var target Key
	if _, err := io.ReadFull(st, target[:]); err != nil {
		st.Reset(CodeCancel)
		return
	}
	// A conflicted owner, a guest or a revoked device is admitted by none.
	_, _, ok := n.cfg.Roster.Admit(target)
	if !ok || target == n.cfg.Keypair.Public || target == requester.Peer().Key {
		stop()
		st.ReplyAndClose(byte(wirepb.ForwardStatus_FORWARD_STATUS_NOT_ADMITTED))
		return
	}
	carrier := n.carrier(target)
	if carrier == nil {
		stop()
		st.ReplyAndClose(byte(wirepb.ForwardStatus_FORWARD_STATUS_UNREACHABLE))
		return
	}
	path, err := carrier.openServiceStream(ctx, 3)
	if err != nil {
		stop()
		st.ReplyAndClose(byte(wirepb.ForwardStatus_FORWARD_STATUS_UNREACHABLE))
		return
	}
	defer path.Reset(CodeCancel)
	if _, err := st.Write([]byte{byte(wirepb.ForwardStatus_FORWARD_STATUS_OK)}); err != nil {
		st.Reset(CodeCancel)
		return
	}
	if !stop() || ctx.Err() != nil {
		st.Reset(CodeCancel)
		return
	}
	n.pipeForward(requester, carrier, st, path)
}

func (n *Network) pipeForward(requester, carrier *Conn, a, b *mux.Stream) {
	// Revoking either end fails both legs at once, not as the copy
	// notices.
	defer requester.link(b)()
	defer carrier.link(a)()
	pipeForward(requester, carrier, a, b, n.done, n.forward.observe)
}

func pipeForward(requester, carrier *Conn, a, b *mux.Stream, done <-chan struct{}, observe func([]byte)) {
	finished := make(chan struct{}, 2)
	copyStream := func(dst, src *mux.Stream) {
		defer func() { finished <- struct{}{} }()
		buf := make([]byte, 32*1024)
		for {
			count, err := src.Read(buf)
			if count > 0 {
				if observe != nil {
					observe(buf[:count])
				}
				if _, writeErr := dst.Write(buf[:count]); writeErr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	go copyStream(a, b)
	go copyStream(b, a)
	remaining := 2
	select {
	case <-finished:
		remaining--
	case <-requester.Done():
	case <-carrier.Done():
	case <-done:
	}
	a.Reset(CodeCancel)
	b.Reset(CodeCancel)
	for range remaining {
		<-finished
	}
}
