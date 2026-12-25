// Package observetest records what keywire reports, for tests.
package observetest

import (
	"context"
	"fmt"
	"sync"

	"github.com/openvandra/keywire/go/observe"
)

// Span is a recorded operation.
type Span struct {
	Op     observe.Op
	End    observe.End
	Ended  int // End calls: exactly 1 once ended
	Parent *Span
}

// Attr returns the value of the attribute key, from the start or the end.
func (s *Span) Attr(key string) (observe.Value, bool) {
	for _, a := range s.End.Attrs {
		if a.Key == key {
			return a.Value, true
		}
	}
	for _, a := range s.Op.Attrs {
		if a.Key == key {
			return a.Value, true
		}
	}
	return observe.Value{}, false
}

// Recorder is an Observer keeping everything it is told. Its zero value
// wants no optional event; set Want for those it wants.
type Recorder struct {
	Want map[string]bool
	// Inject, if set, is what Inject returns.
	Trace observe.TraceContext

	mu        sync.Mutex
	spans     []*Span
	events    []observe.Event
	extracted []observe.TraceContext
	errs      []string
}

type spanKey struct{}

func copyAttrs(a []observe.Attr) []observe.Attr { return append([]observe.Attr(nil), a...) }

func (r *Recorder) Start(ctx context.Context, op observe.Op) (context.Context, observe.EndFunc) {
	s := &Span{Op: observe.Op{Name: op.Name, Attrs: copyAttrs(op.Attrs), Root: op.Root, Links: append([]context.Context(nil), op.Links...)}}
	if p, ok := ctx.Value(spanKey{}).(*Span); ok && !op.Root {
		s.Parent = p
	}
	r.mu.Lock()
	r.spans = append(r.spans, s)
	r.mu.Unlock()
	return context.WithValue(ctx, spanKey{}, s), func(e observe.End) {
		r.mu.Lock()
		defer r.mu.Unlock()
		s.Ended++
		if s.Ended > 1 {
			r.errs = append(r.errs, fmt.Sprintf("%s ended %d times", op.Name, s.Ended))
			return
		}
		s.End = observe.End{Class: e.Class, Detail: e.Detail, Attrs: copyAttrs(e.Attrs), Err: e.Err}
	}
}

func (r *Recorder) Event(_ context.Context, ev observe.Event) {
	r.mu.Lock()
	r.events = append(r.events, observe.Event{Name: ev.Name, Attrs: copyAttrs(ev.Attrs)})
	r.mu.Unlock()
}

func (r *Recorder) Inject(context.Context) observe.TraceContext { return r.Trace }

func (r *Recorder) Extract(ctx context.Context, tc observe.TraceContext, _ observe.Peer) context.Context {
	r.mu.Lock()
	r.extracted = append(r.extracted, tc)
	r.mu.Unlock()
	return ctx
}

func (r *Recorder) WantsEvent(name string) bool { return r.Want[name] }

// Spans returns the operations recorded under name, all if name is empty.
func (r *Recorder) Spans(name string) []*Span {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*Span
	for _, s := range r.spans {
		if name == "" || s.Op.Name == name {
			out = append(out, s)
		}
	}
	return out
}

// Events returns the events recorded under name, all if name is empty.
func (r *Recorder) Events(name string) []observe.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []observe.Event
	for _, e := range r.events {
		if name == "" || e.Name == name {
			out = append(out, e)
		}
	}
	return out
}

// Extracted returns the trace contexts passed to Extract.
func (r *Recorder) Extracted() []observe.TraceContext {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]observe.TraceContext(nil), r.extracted...)
}

// Problems returns End called more than once, and operations still open
// when open is false.
func (r *Recorder) Problems(allowOpen bool) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := append([]string(nil), r.errs...)
	if !allowOpen {
		for _, s := range r.spans {
			if s.Ended == 0 {
				out = append(out, s.Op.Name+" never ended")
			}
		}
	}
	return out
}

var _ observe.Observer = (*Recorder)(nil)
var _ observe.EventFilter = (*Recorder)(nil)
