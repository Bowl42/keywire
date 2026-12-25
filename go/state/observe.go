package state

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strconv"
	"sync"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statepb"
	"github.com/openvandra/keywire/go/internal/statewire"
	"github.com/openvandra/keywire/go/observe"
)

type controlOutcome struct {
	text  string
	class observe.Class
}

func (e *controlOutcome) Error() string        { return e.text }
func (e *controlOutcome) Class() observe.Class { return e.class }

func observationEnd(ctx context.Context, err error) observe.End {
	e := observe.End{Class: observe.ClassOK}
	if err == nil {
		return e
	}
	e.Err = err
	var rej *Rejection
	var f *failure
	var remote *Failure
	var reset *keywire.ResetError
	switch {
	case errors.Is(err, errObservationPanic):
		e.Class, e.Detail = observe.ClassError, "panic"
	case errors.Is(err, ErrIndeterminate), errors.Is(err, ErrOutcomeUnknown):
		e.Class = observe.ClassUnknown
	case errors.As(err, &rej):
		e.Class, e.Detail = observe.ClassRejected, rej.Code
	case errors.Is(err, ErrTimeout), errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, errDeadline):
		e.Class = observe.ClassTimeout
	case errors.Is(err, context.Canceled), errors.Is(err, errCancelled):
		e.Class = observe.ClassCanceled
		cause := "caller"
		if closing, ok := ctx.Value(observationClosingKey{}).(context.Context); ok && closing.Err() != nil {
			cause = "closing"
		}
		e.Attrs = []observe.Attr{observe.MS("cause", cause)}
	case errors.Is(err, keywire.ErrClosed):
		e.Class = observe.ClassClosed
	case errors.Is(err, keywire.ErrUnreachable):
		e.Class = observe.ClassUnreachable
	case errors.Is(err, keywire.ErrBusy):
		e.Class = observe.ClassBusy
	case errors.As(err, &reset), errors.Is(err, io.ErrClosedPipe), errors.Is(err, keywire.ErrStreamClosed):
		e.Class = observe.ClassTransport
	case errors.Is(err, keywire.ErrRefused), errors.Is(err, keywire.ErrNotAdmitted):
		e.Class = observe.ClassRefused
	case errors.Is(err, ErrForbidden), errors.Is(err, errRefusedCheck):
		e.Class = observe.ClassRefused
	case errors.Is(err, errAuthQueueFull), errors.Is(err, ErrFull):
		e.Class = observe.ClassBusy
	case errors.Is(err, errSync), errors.Is(err, errInvalid), errors.Is(err, ErrInvalidExchange), errors.Is(err, errVersion), errors.Is(err, statewire.ErrMalformed), errors.Is(err, statewire.ErrFrame):
		e.Class = observe.ClassProtocol
	case errors.As(err, &f):
		e.Class, e.Detail = failureClass(f.code), f.code
	case errors.As(err, &remote):
		e.Class, e.Detail = failureClass(remote.Code), remote.Code
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		e.Class = observe.ClassTransport
	default:
		e.Class = observe.ClassError
		if c, ok := observe.ClassOf(err); ok {
			e.Class = c
		}
	}
	if e.Class == observe.ClassOK {
		e.Err = nil
	}
	return e
}

func failureClass(code string) observe.Class {
	switch code {
	case "busy":
		return observe.ClassBusy
	case "forbidden":
		return observe.ClassRefused
	case "timeout":
		return observe.ClassTimeout
	case "version", "bad_request":
		return observe.ClassProtocol
	case "indeterminate":
		return observe.ClassUnknown
	default:
		return observe.ClassError
	}
}

// handlerContext keeps the transaction's values, restoring the route's
// absolute deadline and cancellation cause without grafting its values.
func handlerContext(parent, route context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(parent)
	forwardCancellation := func() {
		// Deadlines are reapplied below. CancelCause would turn their Err
		// into Canceled, and a caller's cancellation is inherited directly.
		if route.Err() == context.Canceled && parent.Err() == nil {
			cancel(context.Cause(route))
		}
	}
	stop := context.AfterFunc(route, forwardCancellation)
	forwardCancellation()
	done := func() { stop(); cancel(nil) }
	if due, ok := route.Deadline(); ok {
		// A deadline inherited from the caller must keep the caller's cause;
		// a second timer at the same instant could otherwise win its race.
		if inherited, ok := parent.Deadline(); ok && !due.Before(inherited) {
			return ctx, done
		}
		bounded, cancelDue := context.WithDeadlineCause(ctx, due, errDeadline)
		return bounded, func() { cancelDue(); done() }
	}
	return ctx, done
}

// runHandler runs a command's handler, Call or UnlockedCall, observed.
func runHandler[C Call | UnlockedCall](s *State, parent, route context.Context, h func(context.Context, C) error, call C) (err error) {
	if s.opts.Observer == nil {
		return h(route, call)
	}
	ctx, cancel := handlerContext(parent, route)
	ctx, end := startObservation(s.opts.Observer, ctx, observe.Op{Name: "state.handler"})
	err = errObservationPanic
	defer func() { end(handlerEnd(ctx, err)) }()
	defer cancel()
	return h(ctx, call)
}

// requestObservation is bounded bookkeeping for one request and its optional
// streaming lifetime. It exists only when observation is enabled.
type requestObservationKey struct{}
type requestObservation struct {
	blob                                    *blobObservation
	mu                                      sync.Mutex
	observer                                observe.Observer
	ctx                                     context.Context
	end                                     observe.EndFunc
	attrs                                   []observe.Attr
	streaming, ended, wantBatch             bool
	stop                                    func() bool
	batches, rows, entries, messages, bytes int64
}

func (cl *Client) startRequest(ctx context.Context, kind, name string, id []byte) (context.Context, *requestObservation) {
	attrs := []observe.Attr{observe.MS("kind", kind), observe.S("name", name)}
	if len(id) != 0 {
		attrs = append(attrs, observe.S("command_id", hex.EncodeToString(id)))
	}
	switch c := cl.c.(type) {
	case peer:
		attrs = append(attrs, observe.S("peer", hex.EncodeToString(c.key[:])))
	case *keywire.Conn:
		key := c.Peer().Key
		attrs = append(attrs, observe.S("peer", hex.EncodeToString(key[:])))
	}
	ctx, end := cl.observer.Start(ctx, observe.Op{Name: "state.request", Attrs: attrs})
	r := &requestObservation{observer: cl.observer, ctx: ctx, end: end, attrs: attrs, wantBatch: cl.batch}
	return context.WithValue(ctx, requestObservationKey{}, r), r
}

// streamAttrs is the sole integration point for transport identifiers.
func streamAttrs(st *keywire.Stream) []observe.Attr {
	if ids, ok := any(st).(interface {
		ConnID() uint64
		MuxID() uint64
	}); ok && ids.ConnID() != 0 {
		conn := strconv.FormatUint(ids.ConnID(), 10)
		stream := conn + "/" + strconv.FormatUint(ids.MuxID(), 10)
		return []observe.Attr{observe.S("conn", conn), observe.S("stream", stream)}
	}
	return nil
}
func (r *requestObservation) stream(st *keywire.Stream) {
	r.attrs = append(r.attrs, streamAttrs(st)...)
}
func (r *requestObservation) beginStream() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.beginLocked()
}
func (r *requestObservation) beginLocked() {
	if r.streaming || r.ended {
		return
	}
	r.end(observe.End{Class: observe.ClassOK, Attrs: r.attrs})
	r.ctx, r.end = r.observer.Start(r.ctx, observe.Op{Name: "state.stream", Attrs: r.attrs, Links: []context.Context{r.ctx}})
	r.streaming = true
}
func (r *requestObservation) finish(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.finishLocked(err)
}
func (r *requestObservation) finishLocked(err error) {
	if r.ended {
		return
	}
	r.ended = true
	if r.stop != nil {
		r.stop()
	}
	e := observationEnd(r.ctx, err)
	e.Attrs = append(e.Attrs, r.attrs...)
	if r.blob != nil {
		e.Attrs = append(e.Attrs, r.blob.attrs()...)
	}
	if r.streaming {
		if errors.Is(err, io.EOF) {
			e.Class, e.Err = observe.ClassOK, nil
		}
		e.Attrs = append(e.Attrs, observe.I("batches", r.batches), observe.I("rows", r.rows), observe.I("entries", r.entries), observe.I("messages", r.messages), observe.I("bytes", r.bytes))
	}
	r.end(e)
}
func (r *requestObservation) batch(err error, rows, entries, bytes int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ended {
		return
	}
	if err != nil {
		r.finishLocked(err)
		return
	}
	r.beginLocked()
	r.batches++
	r.rows += rows
	r.entries += entries
	r.bytes += bytes
	if r.wantBatch {
		kind := r.attrs[0]
		count := observe.I("rows", rows)
		if kind.Value.AsString() == "subscribe_log" {
			count = observe.I("entries", entries)
		}
		r.observer.Event(r.ctx, observe.Event{Name: "state.batch", Attrs: []observe.Attr{kind, count, observe.I("bytes", bytes)}})
	}
}

type serverObservation struct {
	trace           bool
	wireMu          sync.Mutex
	wireErr         error
	refusalReported bool
	blob            *blobObservation
	committed       bool
	observer        observe.Observer
	ctx             context.Context
	end             observe.EndFunc
	attrs           []observe.Attr
	err             error
	stream          *requestObservation
	wantBatch       bool
}

func newServerObservation(o observe.Observer, ctx context.Context, c *keywire.Conn, st *keywire.Stream) *serverObservation {
	key := c.Peer().Key
	attrs := []observe.Attr{observe.S("peer", hex.EncodeToString(key[:])), observe.MB("guest", c.Peer().Role == keywire.RoleGuest)}
	attrs = append(attrs, streamAttrs(st)...)
	ctx, end := o.Start(ctx, observe.Op{Name: "state.receive", Attrs: attrs})
	return &serverObservation{observer: o, ctx: ctx, end: end, attrs: attrs}
}
func (r *serverObservation) finish() {
	err := r.err
	r.wireMu.Lock()
	if r.wireErr != nil && err != errObservationPanic {
		err = r.wireErr
	}
	r.wireMu.Unlock()
	if r.stream != nil {
		r.stream.finish(err)
	}
	e := observationEnd(r.ctx, err)
	if r.blob != nil {
		e.Attrs = append(e.Attrs, r.blob.attrs()...)
	}
	var rejected *Rejection
	if r.committed && err != nil && err != errObservationPanic && !errors.As(err, &rejected) {
		e.Detail = "withheld"
	}
	r.end(e)
}
func (r *serverObservation) received(ctx context.Context, h *statewire.Head, env *statepb.Envelope) context.Context {
	kind, name := "", h.Name
	switch h.Body {
	case statewire.BodyCommand:
		kind = "command"
	case statewire.BodyQuery:
		kind = "query"
	case statewire.BodyOpenChannel:
		kind = "open_channel"
	default:
		switch b := env.GetBody().(type) {
		case *statepb.Envelope_Info:
			kind = "info"
		case *statepb.Envelope_Subscribe:
			kind, name = "subscribe", b.Subscribe.GetCollection()
		case *statepb.Envelope_SubscribeLog:
			kind, name = "subscribe_log", b.SubscribeLog.GetLog()
		case *statepb.Envelope_ReadLog:
			kind, name = "read_log", b.ReadLog.GetLog()
		case *statepb.Envelope_ReadOutcome:
			kind = "read_outcome"
		case *statepb.Envelope_ReadBlob:
			kind, name = "read_blob", b.ReadBlob.GetName()
		case *statepb.Envelope_WriteBlob:
			kind, name = "write_blob", b.WriteBlob.GetPrefix()
		case *statepb.Envelope_SyncOpen:
			kind = "sync_open"
		case *statepb.Envelope_SubscribeFeed:
			kind, name = "subscribe_feed", b.SubscribeFeed.GetFeed()
		case *statepb.Envelope_ReadFeed:
			kind, name = "read_feed", b.ReadFeed.GetFeed()
		}
	}
	if kind == "" {
		r.err = errInvalid
		return ctx
	}
	r.attrs = append(r.attrs, observe.MS("kind", kind), observe.S("name", name))
	r.end(observe.End{Class: observe.ClassOK, Attrs: append(r.attrs, observe.B("trace", r.trace))})
	id := h.ID
	if req := env.GetReadOutcome(); req != nil {
		id = req.GetId()
	}
	if len(id) != 0 {
		r.attrs = append(r.attrs, observe.S("command_id", hex.EncodeToString(id)))
	}
	r.ctx, r.end = r.observer.Start(ctx, observe.Op{Name: "state.serve", Attrs: r.attrs})
	r.ctx = context.WithValue(r.ctx, observationAttrsKey{}, r.attrs)
	return r.ctx
}

func (s *State) callAdmit(ctx context.Context, a admission, peer keywire.Peer, route string, payload int) (release func(), err error) {
	if s.opts.Observer != nil {
		var end observe.EndFunc
		ctx, end = startObservation(s.opts.Observer, ctx, observe.Op{Name: "state.admit"})
		err = errObservationPanic
		defer func() { end(handlerEnd(ctx, err)) }()
	}
	return a.admit(ctx, peer, route, payload)
}
func (s *State) queryHandler(ctx context.Context, src QuerySource, peer keywire.Peer, args []byte) (data []byte, err error) {
	if s.opts.Observer != nil {
		var end observe.EndFunc
		ctx, end = startObservation(s.opts.Observer, ctx, observe.Op{Name: "state.handler"})
		err = errObservationPanic
		defer func() { end(handlerEnd(ctx, err)) }()
	}
	return src.Query(ctx, peer, args)
}
func (s *State) channelHandler(ctx context.Context, h ChannelHandler, peer keywire.Peer, payload []byte, ch Channel) (err error) {
	if s.opts.Observer != nil {
		var end observe.EndFunc
		ctx, end = startObservation(s.opts.Observer, ctx, observe.Op{Name: "state.handler"})
		err = errObservationPanic
		defer func() { end(handlerEnd(ctx, err)) }()
	}
	return h(ctx, peer, payload, ch)
}

type observationAttrsKey struct{}

func startObservation(o observe.Observer, ctx context.Context, op observe.Op) (context.Context, observe.EndFunc) {
	if attrs, ok := ctx.Value(observationAttrsKey{}).([]observe.Attr); ok {
		op.Attrs = append(op.Attrs, attrs...)
	}
	return o.Start(ctx, op)
}
func (s *State) busy(ctx context.Context, limit, kind string) {
	s.opts.Observer.Event(ctx, observe.Event{Name: "state.busy", Attrs: []observe.Attr{observe.MS("limit", limit), observe.MS("kind", kind)}})
}
func (s *State) refused(ctx context.Context, kind, stage string, guest bool) {
	s.opts.Observer.Event(ctx, observe.Event{Name: "state.refused", Attrs: []observe.Attr{observe.MS("kind", kind), observe.MS("stage", stage), observe.MB("guest", guest)}})
}

func syncTriggers(mask uint8) (string, string) {
	trigger, set := "round", ""
	for _, triggerBit := range []struct {
		bit  uint8
		name string
	}{{syncTriggerConnect, "connect"}, {syncTriggerChange, "change"}, {syncTriggerRound, "round"}} {
		name := triggerBit.name
		if mask&triggerBit.bit != 0 {
			if set == "" {
				trigger = name
			} else {
				set += ","
			}
			set += name
		}
	}
	if set == "" {
		set = "round"
	}
	return trigger, set
}

func (r *requestObservation) message(bytes int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ended {
		return
	}
	r.messages++
	r.bytes += bytes
	if r.wantBatch {
		r.observer.Event(r.ctx, observe.Event{Name: "state.batch", Attrs: []observe.Attr{observe.MS("kind", "open_channel"), observe.I("bytes", bytes)}})
	}
}
func (r *serverObservation) sent(env *statepb.Envelope) {
	var rows, entries, bytes int64
	kind := ""
	switch b := env.GetBody().(type) {
	case *statepb.Envelope_Rows:
		kind = "subscribe"
		rows = int64(len(b.Rows.Rows))
		for _, row := range b.Rows.Rows {
			bytes += int64(len(row.Data))
		}
	case *statepb.Envelope_Log:
		for _, a := range r.attrs {
			if a.Key == "kind" && a.Value.AsString() == "subscribe_log" {
				kind = "subscribe_log"
			}
		}
		if kind == "" {
			return
		}
		entries = int64(len(b.Log.Entries))
		for _, e := range b.Log.Entries {
			bytes += int64(len(e))
		}
	case *statepb.Envelope_Feed:
		for _, a := range r.attrs {
			if a.Key == "kind" && a.Value.AsString() == "subscribe_feed" {
				kind = "subscribe_feed"
			}
		}
		if kind == "" {
			return
		}
		entries = int64(len(b.Feed.Entries))
		for _, e := range b.Feed.Entries {
			bytes += int64(len(e.Data))
		}
	case *statepb.Envelope_ChannelOpened:
		kind = "open_channel"
	case *statepb.Envelope_ChannelMessage:
		r.message(int64(len(b.ChannelMessage.Data)))
		return
	default:
		return
	}
	if r.stream == nil {
		attrs := []observe.Attr{observe.MS("kind", kind)}
		for _, a := range r.attrs {
			if a.Key != "kind" {
				attrs = append(attrs, a)
			}
		}
		ctx, end := r.observer.Start(r.ctx, observe.Op{Name: "state.stream", Attrs: attrs, Links: []context.Context{r.ctx}})
		r.stream = &requestObservation{observer: r.observer, ctx: ctx, end: end, attrs: attrs, streaming: true, wantBatch: r.wantBatch}
	}
	if kind != "open_channel" {
		r.stream.batch(nil, rows, entries, bytes)
	}
}
func (r *serverObservation) message(bytes int64) {
	if r.stream != nil {
		r.stream.message(bytes)
	}
}

type syncObservationKey struct{}
type syncObservation struct{ sent, received, merged, purged int64 }

type blobObservation struct {
	bytes, chunks int64
	from          uint64
	last          time.Time
	idle          time.Duration
}

func (b *blobObservation) frame(env *statepb.Envelope) {
	if ready := env.GetBlobReady(); ready != nil {
		b.from = ready.GetHeld()
	}
	if data := env.GetBlob(); data != nil {
		b.bytes += int64(len(data.Data))
	}
}
func (b *blobObservation) attrs() []observe.Attr {
	return []observe.Attr{observe.I("bytes", b.bytes), observe.I("chunks", b.chunks), observe.I("from", int64(b.from)), observe.D("wait_idle", b.idle)}
}

func (r *serverObservation) kind() string {
	for _, a := range r.attrs {
		if a.Key == "kind" {
			return a.Value.AsString()
		}
	}
	return ""
}

type observationClosingKey struct{}

func (b *blobObservation) chunk() {
	now := time.Now()
	if !b.last.IsZero() {
		b.idle = max(b.idle, now.Sub(b.last))
	}
	b.last = now
	b.chunks++
}

var errObservationPanic = errors.New("keywire: state callback did not return")

func handlerEnd(ctx context.Context, err error) observe.End {
	if err == errObservationPanic {
		return observationEnd(ctx, err)
	}
	if pastDue(ctx) {
		return observationEnd(ctx, errDeadline)
	}
	return observationEnd(ctx, err)
}

// wireFailure retains failures that the serving loops otherwise treat as
// an ended stream, without changing their control flow.
func (r *serverObservation) wireFailure(err error) {
	if err == nil || errors.Is(err, io.EOF) {
		return
	}
	r.wireMu.Lock()
	if r.wireErr == nil {
		r.wireErr = err
	}
	r.wireMu.Unlock()
}
