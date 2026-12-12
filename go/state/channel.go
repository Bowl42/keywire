package state

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	keywire "github.com/Bowl42/keywire/go"
	"github.com/Bowl42/keywire/go/internal/statepb"
	"github.com/Bowl42/keywire/go/internal/statewire"
)

// Channel carries messages both ways between a client and a channel
// handler.
type Channel interface {
	// Send sends one message of at most MaxChannelMessage bytes. A Send
	// cancelled while blocked abandons the channel.
	Send(ctx context.Context, data []byte) error
	// Recv returns the next message; io.EOF once the other side ended
	// cleanly, a *Failure if the Node ended it with one.
	Recv(ctx context.Context) ([]byte, error)
	// Close ends this side's sending.
	Close() error
}

// ChannelHandler serves one opened channel. Its ctx ends when the peer
// goes away. A *Rejection ends the channel with a Failure of its code,
// another error with Failure "internal"; nil ends it cleanly.
type ChannelHandler func(ctx context.Context, peer keywire.Peer, payload []byte, ch Channel) error

var errChannelEnded = errors.New("keywire: state channel ended")

// channel is one side of an open channel.
type channel struct {
	x       *conv
	client  bool
	max     int
	in      chan []byte
	done    chan struct{}
	err     error // set before done closes
	stop    chan struct{}
	stopped sync.Once

	mu     sync.Mutex
	closed bool

	// g, on the Node's side, holds back sending and handing received
	// messages to the handler while the channel is unchecked.
	g *guard
	// held is a received message the handler has not been handed yet.
	rmu  sync.Mutex
	held []byte
	has  bool
}

func newChannel(x *conv, client bool, max int) *channel {
	return &channel{x: x, client: client, max: max, in: make(chan []byte), done: make(chan struct{}), stop: make(chan struct{})}
}

func (ch *channel) stopReading() { ch.stopped.Do(func() { close(ch.stop) }) }

// read takes the other side's messages until it ends.
func (ch *channel) read() {
	if ch.x.server != nil {
		defer func() { ch.x.server.wireFailure(ch.err) }()
	}
	if ch.x.observation != nil {
		defer func() { ch.x.observation.finish(ch.err) }()
	}
	defer close(ch.done)
	for {
		env, err := ch.x.recv(false)
		if err != nil {
			// Only a message breaking the protocol resets the stream; one
			// that ended is left as it ended.
			if errors.Is(err, errVersion) || errors.Is(err, statewire.ErrMalformed) || errors.Is(err, statewire.ErrFrame) {
				ch.x.st.Reset(codeInvalid)
				err = ErrInvalidExchange
			}
			ch.err = err
			return
		}
		var data []byte
		switch b := env.Body.(type) {
		case *statepb.Envelope_ChannelMessage:
			data = b.ChannelMessage.GetData()
		case *statepb.Envelope_Failure:
			if ch.client {
				ch.err = &Failure{Code: b.Failure.GetCode(), Message: b.Failure.GetMessage()}
				return
			}
		}
		if data == nil && env.GetChannelMessage() == nil || len(data) > ch.max {
			ch.x.st.Reset(codeInvalid)
			ch.err = ErrInvalidExchange
			return
		}
		if ch.x.observation != nil {
			ch.x.observation.message(int64(len(data)))
		}
		if ch.x.server != nil {
			ch.x.server.message(int64(len(data)))
		}
		if data == nil {
			data = []byte{}
		}
		select {
		case ch.in <- data:
		case <-ch.stop:
		}
	}
}

func (ch *channel) Recv(ctx context.Context) ([]byte, error) {
	if ch.g == nil {
		return ch.recv(ctx)
	}
	ch.rmu.Lock()
	defer ch.rmu.Unlock()
	for {
		if !ch.has {
			data, err := ch.recv(ctx)
			if err != nil {
				return nil, err
			}
			ch.held, ch.has = data, true
		}
		// A message is handed over only under a check at the current
		// pair; one held back waits for the next to pass.
		at, err := ch.g.wait(ctx)
		if err != nil {
			return nil, channelRefused(err)
		}
		var data []byte
		if ch.g.take(at, func() { data, ch.held, ch.has = ch.held, nil, false }) {
			return data, nil
		}
	}
}

// channelRefused is the error a handler's call fails with once a check
// refused the channel.
func channelRefused(err error) error {
	var f *failure
	if errors.As(err, &f) {
		return ErrForbidden
	}
	return err
}

// ended is err, or ErrForbidden if ctx ended because a check refused the
// channel.
func (ch *channel) ended(ctx context.Context, err error) error {
	if ch.g != nil && refusedOrNil(ch.g.why(ctx)) != nil {
		return ErrForbidden
	}
	return err
}

func (ch *channel) recv(ctx context.Context) ([]byte, error) {
	select {
	case data := <-ch.in:
		return data, nil
	case <-ch.done:
		return nil, ch.err
	case <-ctx.Done():
		select {
		case <-ch.done:
			return nil, ch.err
		default:
			return nil, ctx.Err()
		}
	}
}

func (ch *channel) Send(ctx context.Context, data []byte) error {
	if len(data) > ch.max {
		return ErrFull
	}
	if err := ctx.Err(); err != nil {
		return ch.ended(ctx, err)
	}
	stop := context.AfterFunc(ctx, func() { ch.x.st.Reset(codeRefused) })
	defer stop()
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if ch.closed {
		return errChannelEnded
	}
	if ch.client {
		select {
		case <-ch.done:
			if !errors.Is(ch.err, io.EOF) {
				return ch.err
			}
			return errChannelEnded
		default:
		}
	}
	send := func() error {
		err := ch.x.send(&statepb.Envelope{Body: &statepb.Envelope_ChannelMessage{ChannelMessage: &statepb.ChannelMessage{Data: data}}})
		if err == nil && ch.x.observation != nil {
			ch.x.observation.message(int64(len(data)))
		}
		return err
	}
	var err error
	if ch.g != nil {
		// Sent only under a check at the current revisions: an unchecked
		// channel's Send waits for its check, which passes or refuses
		// within AuthorizeTimeout.
		var f *failure
		if err = ch.g.pass(ctx, send); errors.As(err, &f) {
			return channelRefused(err)
		}
	} else {
		err = send()
	}
	if ctx.Err() != nil {
		return ch.ended(ctx, ctx.Err())
	}
	return err
}

func (ch *channel) Close() error {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if ch.closed {
		return nil
	}
	ch.closed = true
	return ch.x.st.CloseWrite()
}

// serveChannel serves a channel open from its head h: Access, a slot and
// Authorize, then its admission, before its payload is read.
func (s *State) serveChannel(ctx context.Context, c *keywire.Conn, x *conv, peer keywire.Peer, role Access, h *statewire.Head) error {
	name := h.Name
	reg := s.reg.channels[name]
	if reg == nil {
		if role == Guests {
			return errForbidden
		}
		return notFound("no channel named " + name)
	}
	if reg.access&role == 0 {
		return errForbidden
	}
	cs := s.conn(c)
	if cs == nil {
		if s.opts.Observer != nil {
			s.busy(ctx, "channels_per_conn", "open_channel")
		}
		return errBusy
	}
	select {
	case cs.channels <- struct{}{}:
		defer func() { <-cs.channels }()
	default:
		if s.opts.Observer != nil {
			s.busy(ctx, "channels_per_conn", "open_channel")
		}
		return errBusy
	}
	g, ctx := s.guard(ctx, c, x.st, peer, KindOpenChannel, name, func() Access { return reg.access })
	// The guard outlives this function: serve ends it once the answer is
	// sent, so a failure answered after a refusal is the State's
	// forbidden, never what an Admit or handler returned.
	gctx := ctx
	defer func() { x.g, x.gctx = g, gctx }()
	var f *failure
	// The open's own check passes before it is admitted: a peer refused
	// holds no admission.
	if _, err := g.wait(ctx); err != nil {
		if errors.As(err, &f) {
			return f
		}
		return nil
	}
	env, release, due, err := s.admitted(ctx, x, h, reg.admission, peer, name)
	if err != nil {
		return err
	}
	// Released once the handler returned, whatever ended the channel.
	defer release()
	req := env.GetOpenChannel()
	// The deadline, if any, bounds what follows: channel_opened's wait
	// for the guard and write, and the handler, which it ends.
	ctx, cancelDue := withDue(ctx, due)
	defer cancelDue()
	if pastDue(ctx) {
		return errTimedOut
	}
	if !due.IsZero() {
		_ = x.st.SetWriteDeadline(due)
	}
	err = g.pass(ctx, func() error {
		return x.send(&statepb.Envelope{Body: &statepb.Envelope_ChannelOpened{ChannelOpened: &statepb.ChannelOpened{}}})
	})
	_ = x.st.SetWriteDeadline(time.Time{})
	if err != nil {
		if errors.As(overdue(ctx, err, errTimedOut), &f) {
			return f
		}
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	x.st.SetWriteCompression(reg.compress)
	ch := newChannel(x, false, s.limits.MaxChannelMessage)
	ch.g = g
	defer ch.stopReading()
	go func() {
		// The peer ended its side, went away or broke the stream: the
		// handler's work ends.
		ch.read()
		cancel()
	}()
	// A refusal before the handler starts ends the channel, nothing run,
	// as does its deadline.
	if gctx.Err() != nil {
		return errCancelled
	}
	if pastDue(ctx) {
		return errTimedOut
	}
	err = s.channelHandler(ctx, reg.h, peer, req.GetPayload(), ch)
	if !due.IsZero() {
		// What the handler sent is gone by the deadline, or the channel
		// is reset with code 1: on a compressed stream, the encoder may
		// still hold the last of it, which it sends whatever the write
		// deadline. The drain is a write in progress, as a guarded send's
		// is: a refusal, or the peer going away, resets the stream, which
		// ends it at once.
		_ = x.st.SetWriteDeadline(due)
		stop := context.AfterFunc(gctx, func() { x.st.Reset(codeRefused) })
		derr := x.st.Drain()
		stop()
		_ = x.st.SetWriteDeadline(time.Time{})
		if errors.Is(derr, os.ErrDeadlineExceeded) {
			return errTimedOutSent
		}
	}
	if refused := refusedOrNil(g.why(ctx)); refused != nil {
		return refused
	}
	ch.mu.Lock()
	closed := ch.closed
	ch.mu.Unlock()
	var rej *Rejection
	switch {
	case pastDue(ctx):
		// The deadline ended the handler: the channel ends timeout,
		// whatever it returned, unless its side was closed already.
		if closed {
			return nil
		}
		return errTimedOut
	case err == nil:
		return nil
	case errors.As(err, &rej) && validCode(rej.Code) && validMessage(rej.Message):
		if closed {
			return nil
		}
		return &failure{code: rej.Code, msg: rej.Message, reason: rej}
	case ctx.Err() != nil:
		return errCancelled
	}
	return failInternal(nil)
}

// errCancelled ends a stream whose peer went away: nothing is told.
var errCancelled = errors.New("keywire: state stream cancelled")

// ChannelRoute returns the original carrier of a stream-backed channel.
// A foreign implementation, wrapper or unbacked channel returns zero, false.
func ChannelRoute(ch Channel) (keywire.StreamRoute, bool) {
	c, ok := ch.(*channel)
	if !ok || c == nil || c.x == nil || c.x.st == nil {
		return keywire.StreamRoute{}, false
	}
	r := c.x.st.Route()
	if r.ConnID == 0 {
		return keywire.StreamRoute{}, false
	}
	return r, true
}
