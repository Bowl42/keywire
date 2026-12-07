// Package observe is how keywire reports what it does to an application
// that traces or measures it (spec/observe.md). It depends on nothing
// outside the standard library; go/otel adapts an Observer to
// OpenTelemetry.
package observe

import (
	"context"
	"errors"
	"time"
)

// An Observer is told of operations and events. Its methods are called on
// any goroutine, many at once, and must not block or call back into
// keywire. Arguments are borrowed for the call: an Observer that keeps
// them copies them.
type Observer interface {
	// Start is called as an operation begins. It returns a non-nil
	// context derived from ctx (keeping its cancellation, deadline and
	// values) under which the operation continues, and a non-nil End
	// function, which keywire calls exactly once as the operation ends.
	Start(ctx context.Context, op Op) (context.Context, EndFunc)
	// Event records something that happened at an instant.
	Event(ctx context.Context, ev Event)
	// Inject returns ctx's trace context for a request to another
	// device; the zero TraceContext for none.
	Inject(ctx context.Context) TraceContext
	// Extract returns a non-nil context derived from ctx that continues
	// tc, a trace context a peer sent, which has passed CheckTrace. tc is
	// untrusted: it confers no authority, deadline or sampling decision.
	Extract(ctx context.Context, tc TraceContext, from Peer) context.Context
}

// EndFunc ends an operation.
type EndFunc func(End)

// Op is an operation as it starts.
type Op struct {
	// Name is one of the names of spec/observe.md.
	Name  string
	Attrs []Attr
	// Root starts a trace of its own rather than a child of ctx's span;
	// Links then say what it belongs to.
	Root bool
	// Links are the contexts of related operations this one is not a
	// child of.
	Links []context.Context
}

// End is how an operation ended.
type End struct {
	Class Class
	// Detail is trace-only detail: an application's rejection code, a
	// raw reset code, a Failure code. Never error text.
	Detail string
	Attrs  []Attr
	// Err is the error, for an Observer that opts in to error text; nil
	// when Class is ClassOK, even after an expected rollback.
	Err error
}

// Event is something that happened at an instant.
type Event struct {
	Name  string
	Attrs []Attr
}

// Attr is a named value. Metric marks one of the operation's metric
// labels, of a small fixed set of values; any other labels spans only.
type Attr struct {
	Key    string
	Value  Value
	Metric bool
}

// Peer is the device a trace context came from.
type Peer struct {
	Key [32]byte
	// Role is "owner", "member" or "guest"; empty when unknown.
	Role string
}

// TraceContext is a W3C trace context.
type TraceContext struct {
	Parent string // traceparent; empty for none
	State  string // tracestate; empty when Parent is
}

// An EventFilter, if an Observer is one, is asked once, as each option
// taking the Observer is applied, which optional events it wants. An
// Observer that is not one gets no optional event.
type EventFilter interface {
	WantsEvent(name string) bool
}

// Wants says whether o wants the optional event name.
func Wants(o Observer, name string) bool {
	f, ok := o.(EventFilter)
	return ok && f.WantsEvent(name)
}

// Class is an outcome class, the only outcome a metric is labelled with.
type Class uint8

const (
	ClassError       Class = iota // anything else
	ClassOK                       // success
	ClassCanceled                 // cancelled; the attribute cause says why
	ClassTimeout                  // a keywire bound
	ClassRefused                  // the peer or a policy said no
	ClassRejected                 // an application's handler rejected
	ClassBusy                     // a capacity limit
	ClassUnreachable              // no path to the peer
	ClassTransport                // a network or path error
	ClassProtocol                 // a malformed or unexpected message
	ClassClosed                   // the Network, State or store closed
	ClassUnknown                  // an outcome keywire cannot know
	numClasses
)

var classNames = [numClasses]string{
	ClassError:       "error",
	ClassOK:          "ok",
	ClassCanceled:    "canceled",
	ClassTimeout:     "timeout",
	ClassRefused:     "refused",
	ClassRejected:    "rejected",
	ClassBusy:        "busy",
	ClassUnreachable: "unreachable",
	ClassTransport:   "transport",
	ClassProtocol:    "protocol",
	ClassClosed:      "closed",
	ClassUnknown:     "unknown",
}

// String returns the class's name; "error" for a class outside the set.
func (c Class) String() string {
	if c >= numClasses {
		return "error"
	}
	return classNames[c]
}

// Valid says whether c is one of the fixed classes.
func (c Class) Valid() bool { return c < numClasses }

// A Classed error says its outcome class itself, so that an expected
// rollback is not reported as an error by a package that only sees the
// error. It classifies only a callback's error whose rollback succeeded:
// a terminal failure of the transaction takes precedence, whatever error
// it wraps.
type Classed interface {
	error
	Class() Class
}

// ClassOf returns the class of the first Classed error in err's chain, and
// whether there is one. A class outside the set is ClassError.
func ClassOf(err error) (Class, bool) {
	var c Classed
	if !errors.As(err, &c) {
		return ClassError, false
	}
	if k := c.Class(); k.Valid() {
		return k, true
	}
	return ClassError, true
}

// Kind is the kind of a Value.
type Kind uint8

const (
	KindString Kind = iota
	KindInt
	KindBool
	KindDuration
)

// Value is a string, an int64, a bool or a duration.
type Value struct {
	kind Kind
	s    string
	n    int64
}

func String(s string) Value          { return Value{kind: KindString, s: s} }
func Int(v int64) Value              { return Value{kind: KindInt, n: v} }
func Duration(d time.Duration) Value { return Value{kind: KindDuration, n: int64(d)} }

func Bool(v bool) Value {
	if v {
		return Value{kind: KindBool, n: 1}
	}
	return Value{kind: KindBool}
}

func (v Value) Kind() Kind                { return v.kind }
func (v Value) AsString() string          { return v.s }
func (v Value) AsInt() int64              { return v.n }
func (v Value) AsBool() bool              { return v.n != 0 }
func (v Value) AsDuration() time.Duration { return time.Duration(v.n) }

// Attribute constructors. M* mark a metric label.

func S(key, v string) Attr               { return Attr{Key: key, Value: String(v)} }
func I(key string, v int64) Attr         { return Attr{Key: key, Value: Int(v)} }
func B(key string, v bool) Attr          { return Attr{Key: key, Value: Bool(v)} }
func D(key string, v time.Duration) Attr { return Attr{Key: key, Value: Duration(v)} }
func MS(key, v string) Attr              { return Attr{Key: key, Value: String(v), Metric: true} }
func MB(key string, v bool) Attr         { return Attr{Key: key, Value: Bool(v), Metric: true} }
