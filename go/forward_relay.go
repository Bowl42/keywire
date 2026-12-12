package keywire

import (
	"context"
	"errors"
	"io"
	"sync"

	"github.com/Bowl42/keywire/go/internal/mux"
	"github.com/Bowl42/keywire/go/internal/wirepb"
	"github.com/Bowl42/keywire/go/observe"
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
		if c.peer.Key != key || c.second != "" || nodeForwarded(c.peer) || !n.peerConnLocked(c) || c.retiringLocked() || silent(c) {
			continue
		}
		if best == nil || pathClass(c) > pathClass(best) || pathClass(c) == pathClass(best) && c.order > best.order {
			best = c
		}
	}
	return best
}

func (n *Network) serveForward(requester *Conn, st *mux.Stream) {
	n.serveForwardSlot(requester, st, nil)
}

func (n *Network) serveForwardSlot(requester *Conn, st *mux.Stream, slot <-chan struct{}) {
	var end observe.EndFunc
	var operation context.Context
	var carrier *Conn
	var bytesIn, bytesOut int64
	var pipeErr error
	if n.cfg.Observer != nil {
		defer func() {
			if end == nil {
				return
			}
			e := n.endObserved(operation, pipeErr)
			if requester.revoking.Load() || carrier != nil && carrier.revoking.Load() {
				e.Class = observe.ClassRefused
			}
			e.Attrs = append(e.Attrs, observe.I("bytes_in", bytesIn), observe.I("bytes_out", bytesOut))
			end(e)
		}()
	}

	if slot != nil {
		defer func() { <-slot; n.forward.active.Add(-1) }()
	}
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
		n.replyForward(requester, st, target, wirepb.ForwardStatus_FORWARD_STATUS_NOT_ADMITTED)
		return
	}
	carrier = n.carrier(target)
	if carrier == nil {
		stop()
		n.replyForward(requester, st, target, wirepb.ForwardStatus_FORWARD_STATUS_UNREACHABLE)
		return
	}
	// The forward is bound to both ends before its second leg opens: a
	// revocation of either, from here on, fails both legs before it
	// returns.
	f := &forwardLegs{cancel: cancel, legs: []*mux.Stream{st}}
	unlinkRequester, ok := requester.onRevoke(f.end)
	if !ok {
		stop()
		st.Reset(mux.CodeRefused)
		return
	}
	defer unlinkRequester()
	unlinkCarrier, ok := carrier.onRevoke(f.end)
	if !ok {
		stop()
		n.replyForward(requester, st, target, wirepb.ForwardStatus_FORWARD_STATUS_UNREACHABLE)
		return
	}
	defer unlinkCarrier()
	path, err := f.open(ctx, carrier)
	if err != nil {
		stop()
		n.replyForward(requester, st, target, wirepb.ForwardStatus_FORWARD_STATUS_UNREACHABLE)
		return
	}
	defer path.Reset(CodeCancel)
	// Both legs carry a whole connection between two other devices.
	st.Keep()
	path.Keep()
	if n.forward.opened != nil {
		n.forward.opened(st, path)
	}
	if n.cfg.Observer != nil {
		n.forwardStatusObserved(requester, target, "ok")
	}
	if _, err := st.Write([]byte{byte(wirepb.ForwardStatus_FORWARD_STATUS_OK)}); err != nil {
		st.Reset(CodeCancel)
		return
	}
	if !stop() || ctx.Err() != nil {
		st.Reset(CodeCancel)
		return
	}
	if n.cfg.Observer != nil {
		operation, end = n.cfg.Observer.Start(context.Background(), observe.Op{Name: "keywire.forward", Attrs: []observe.Attr{observe.S("peer", requester.peer.Key.String()), observe.S("target", target.String())}})
	}
	bytesIn, bytesOut, pipeErr = n.pipeForward(requester, carrier, st, path)
}

// forwardLegs are the streams of one forward through this Node: the
// requester's, then the one opened on the carrier.
type forwardLegs struct {
	// cancel ends the forward's setup.
	cancel context.CancelFunc
	mu     sync.Mutex
	ended  bool
	legs   []*mux.Stream
}

// open opens the carrier's leg, unless the forward has ended; an end that
// comes meanwhile cancels the open and then resets the leg it made.
func (f *forwardLegs) open(ctx context.Context, carrier *Conn) (*mux.Stream, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ended {
		return nil, ErrRefused
	}
	path, err := carrier.openServiceStream(ctx, 3)
	if err == nil {
		f.legs = append(f.legs, path)
	}
	return path, err
}

// end fails the forward, as a revocation of either end does: it cancels
// the setup, so that an open in progress returns without waiting on the
// peer, then resets every leg with code 1.
func (f *forwardLegs) end() {
	f.cancel()
	f.mu.Lock()
	f.ended = true
	legs := f.legs
	f.mu.Unlock()
	for _, st := range legs {
		st.Reset(mux.CodeRefused)
	}
}

func (n *Network) pipeForward(requester, carrier *Conn, a, b *mux.Stream) (int64, int64, error) {
	if n.cfg.Observer == nil {
		pipeForward(requester, carrier, a, b, n.done, n.forward.observe)
		return 0, 0, nil
	}
	return pipeForwardObserved(requester, carrier, a, b, n.done, n.forward.observe)
}

func pipeForwardObserved(requester, carrier *Conn, a, b *mux.Stream, done <-chan struct{}, observe func([]byte)) (in, out int64, resultErr error) {
	type copied struct {
		incoming bool
		bytes    int64
		err      error
	}
	finished := make(chan copied, 2)
	copyStream := func(dst, src *mux.Stream, incoming bool) {
		result := copied{incoming: incoming}
		defer func() { finished <- result }()
		buf := make([]byte, 32*1024)
		for {
			count, err := src.Read(buf)
			if count > 0 {
				if observe != nil {
					observe(buf[:count])
				}
				written, writeErr := dst.Write(buf[:count])
				result.bytes += int64(written)
				if writeErr != nil {
					result.err = writeErr
					return
				}
			}
			if err != nil {
				if !errors.Is(err, io.EOF) {
					result.err = err
				}
				return
			}
		}
	}
	go copyStream(a, b, false)
	go copyStream(b, a, true)
	add := func(r copied) {
		if r.incoming {
			in += r.bytes
		} else {
			out += r.bytes
		}
	}
	remaining := 2
	select {
	case r := <-finished:
		add(r)
		resultErr = r.err
		remaining--
	case <-requester.Done():
		resultErr = requester.Err()
	case <-carrier.Done():
		resultErr = carrier.Err()
	case <-done:
		resultErr = ErrClosed
	}
	a.Reset(CodeCancel)
	b.Reset(CodeCancel)
	for range remaining {
		add(<-finished)
	}
	return
}

// pipeForward copies between a, a stream of requester, and b, one of
// carrier, until either leg ends or either connection does, then resets
// both. It reports which ended it, content-free: "leg" (a leg was reset,
// closed or failed), "requester" or "carrier" (that connection ended), or
// "closing".
func pipeForward(requester, carrier *Conn, a, b *mux.Stream, done <-chan struct{}, observe func([]byte)) (ended string) {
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
		ended = "leg"
	case <-requester.Done():
		ended = "requester"
	case <-carrier.Done():
		ended = "carrier"
	case <-done:
		ended = "closing"
	}
	a.Reset(CodeCancel)
	b.Reset(CodeCancel)
	for range remaining {
		<-finished
	}
	return ended
}
