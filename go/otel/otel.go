// Package otel adapts keywire observations to OpenTelemetry's API. It installs
// no global providers or propagators; applications own export and SDK setup.
package otel

import (
	"context"
	"time"

	"github.com/openvandra/keywire/go/observe"
	api "go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

const scope = "github.com/openvandra/keywire/go/otel"

// Bounds apply before allocation, including to callers outside keywire. The
// fixed reporting points use fewer attributes; excess attributes/links drop.
const maxAttrs = 64
const maxLinks = 128

// Option configures an adapter.
type Option func(*config)
type config struct {
	tp                            trace.TracerProvider
	mp                            metric.MeterProvider
	propagation, errorText, batch bool
	remoteParent                  func(observe.Peer) bool
}

// WithTracerProvider selects the tracer provider. Nil uses the global at New.
func WithTracerProvider(p trace.TracerProvider) Option { return func(c *config) { c.tp = p } }

// WithMeterProvider selects the meter provider. Nil uses the global at New.
func WithMeterProvider(p metric.MeterProvider) Option { return func(c *config) { c.mp = p } }

// WithPropagation controls outgoing trace context; off by default, since a
// responder of a release before trace contexts refuses a request carrying one.
func WithPropagation(v bool) Option { return func(c *config) { c.propagation = v } }

// WithRemoteParent selects peers allowed to supply a parent. Nil uses the
// default: owners and members. Other peers supply a link on a new root.
func WithRemoteParent(f func(observe.Peer) bool) Option {
	return func(c *config) { c.remoteParent = f }
}

// WithErrorText opts into recording End.Err as an exception event.
func WithErrorText(v bool) Option { return func(c *config) { c.errorText = v } }

// WithBatchEvents opts into state.batch span events.
func WithBatchEvents(v bool) Option { return func(c *config) { c.batch = v } }

var operationNames = [...]string{
	"keywire.connect.wait", "keywire.connect", "keywire.dial", "keywire.rtc", "keywire.accept", "keywire.relay.register", "keywire.forward", "keywire.stream.open",
	"state.request", "state.stream", "state.receive", "state.serve", "state.authorize", "state.authorize.callback", "state.admit", "state.payload", "state.key", "state.update", "state.handler", "state.answer", "state.outcomes.drop", "state.sync", "store.update", "store.read",
}
var counterNames = [...]string{"keywire.limit", "state.busy", "state.refused", "keywire.forward.status"}

type observer struct {
	config
	tracer                         trace.Tracer
	durations                      map[string]metric.Float64Histogram
	counters                       map[string]metric.Int64Counter
	connections, streams, inflight metric.Int64UpDownCounter
	longWait                       metric.Float64Histogram
	credit, queue                  metric.Float64Counter
}

// New reads default providers now and creates all instruments once. Its maps
// contain only the fixed names in spec/observe.md and never grow. Unknown
// operations still produce spans, but cannot create metric instruments.
// Instrument creation failures disable that instrument only.
func New(opts ...Option) observe.Observer {
	c := config{}
	for _, opt := range opts {
		opt(&c)
	}
	if c.tp == nil {
		c.tp = api.GetTracerProvider()
	}
	if c.mp == nil {
		c.mp = api.GetMeterProvider()
	}
	if c.remoteParent == nil {
		c.remoteParent = func(p observe.Peer) bool { return p.Role == "owner" || p.Role == "member" }
	}
	o := &observer{config: c, tracer: c.tp.Tracer(scope), durations: make(map[string]metric.Float64Histogram, len(operationNames)), counters: make(map[string]metric.Int64Counter, len(counterNames))}
	m := c.mp.Meter(scope)
	for _, name := range operationNames {
		if h, err := m.Float64Histogram(name+".duration", metric.WithUnit("s")); err == nil {
			o.durations[name] = h
		}
	}
	for _, name := range counterNames {
		if h, err := m.Int64Counter(name + ".count"); err == nil {
			o.counters[name] = h
		}
	}
	o.connections, _ = m.Int64UpDownCounter("keywire.connections")
	o.streams, _ = m.Int64UpDownCounter("keywire.streams")
	o.inflight, _ = m.Int64UpDownCounter("state.inflight")
	o.longWait, _ = m.Float64Histogram("keywire.stream.long_wait.duration", metric.WithUnit("s"))
	o.credit, _ = m.Float64Counter("keywire.stream.wait_credit", metric.WithUnit("s"))
	o.queue, _ = m.Float64Counter("keywire.stream.wait_queue", metric.WithUnit("s"))
	return o
}

func value(a observe.Attr) attribute.KeyValue {
	switch a.Value.Kind() {
	case observe.KindInt:
		return attribute.Int64(a.Key, a.Value.AsInt())
	case observe.KindBool:
		return attribute.Bool(a.Key, a.Value.AsBool())
	case observe.KindDuration:
		return attribute.Int64(a.Key, int64(a.Value.AsDuration()))
	default:
		return attribute.String(a.Key, a.Value.AsString())
	}
}
func attrs(as []observe.Attr, metrics bool) []attribute.KeyValue {
	out := make([]attribute.KeyValue, 0, min(len(as), maxAttrs))
	for _, a := range as {
		if !metrics || a.Metric {
			out = append(out, value(a))
			if len(out) == maxAttrs {
				break
			}
		}
	}
	return out
}

// labels deliberately selects by key, even when a lifecycle event's side or
// service is trace-only: these instruments have their own fixed label sets.
func labels(as []observe.Attr, keys ...string) []attribute.KeyValue {
	out := make([]attribute.KeyValue, 0, len(keys))
	for _, key := range keys {
		v := attribute.String(key, "unknown")
		for _, a := range as {
			if a.Key == key {
				v = value(a)
			}
		}
		out = append(out, v)
	}
	return out
}

type remoteLinkKey struct{}

func (o *observer) Start(ctx context.Context, op observe.Op) (context.Context, observe.EndFunc) {
	started := time.Now()
	options := []trace.SpanStartOption{trace.WithAttributes(attrs(op.Attrs, false)...)}
	remote, _ := ctx.Value(remoteLinkKey{}).(trace.SpanContext)
	if op.Root || remote.IsValid() {
		options = append(options, trace.WithNewRoot())
	}
	links := make([]trace.Link, 0, min(len(op.Links), maxLinks)+1)
	if remote.IsValid() {
		links = append(links, trace.Link{SpanContext: remote})
	}
	for _, c := range op.Links[:min(len(op.Links), maxLinks)] {
		if sc := trace.SpanContextFromContext(c); sc.IsValid() {
			links = append(links, trace.Link{SpanContext: sc})
		}
	}
	options = append(options, trace.WithLinks(links...))
	// Consume the pending remote link so children remain children of this span.
	if remote.IsValid() {
		ctx = context.WithValue(ctx, remoteLinkKey{}, trace.SpanContext{})
	}
	ctx, span := o.tracer.Start(ctx, op.Name, options...)
	h := o.durations[op.Name]
	startAttrs := attrs(op.Attrs, true) // copy borrowed attributes before returning
	var inflight []attribute.KeyValue
	if op.Name == "state.serve" && o.inflight != nil {
		inflight = labels(op.Attrs, "kind")
		o.inflight.Add(ctx, 1, metric.WithAttributes(inflight...))
	}
	return ctx, func(e observe.End) {
		elapsed := time.Since(started).Seconds()
		span.SetAttributes(attrs(e.Attrs, false)...)
		span.SetAttributes(attribute.String("keywire.class", e.Class.String()))
		if e.Detail != "" {
			span.SetAttributes(attribute.String("keywire.detail", e.Detail))
		}
		if e.Class != observe.ClassOK && e.Class != observe.ClassCanceled {
			span.SetStatus(codes.Error, e.Class.String())
		}
		if o.errorText && e.Err != nil {
			span.RecordError(e.Err)
		}
		if h != nil {
			a := make([]attribute.KeyValue, 0, 2*maxAttrs+1)
			a = append(a, startAttrs...)
			a = append(a, attrs(e.Attrs, true)...)
			a = append(a, attribute.String("class", e.Class.String()))
			h.Record(ctx, elapsed, metric.WithAttributes(a...))
		}
		if inflight != nil {
			o.inflight.Add(ctx, -1, metric.WithAttributes(inflight...))
		}
		span.End()
	}
}

func (o *observer) WantsEvent(name string) bool { return name == "state.batch" && o.batch }
func duration(as []observe.Attr, key string) float64 {
	for _, a := range as {
		if a.Key == key && a.Value.Kind() == observe.KindDuration {
			return a.Value.AsDuration().Seconds()
		}
	}
	return 0
}
func (o *observer) Event(ctx context.Context, ev observe.Event) {
	if ev.Name == "state.batch" && !o.batch {
		return
	}
	if span := trace.SpanFromContext(ctx); span.IsRecording() {
		span.AddEvent(ev.Name, trace.WithAttributes(attrs(ev.Attrs, false)...))
	} else if eventRoot(ev) {
		// Lifecycle reporters need no retained span or per-connection state.
		// Explicit timestamps make the event span instantaneous, and NewRoot
		// prevents an unsampled or ended context span from becoming its parent.
		now := time.Now()
		_, span := o.tracer.Start(ctx, ev.Name, trace.WithNewRoot(),
			trace.WithTimestamp(now), trace.WithAttributes(attrs(ev.Attrs, false)...))
		span.End(trace.WithTimestamp(now))
	}
	if c := o.counters[ev.Name]; c != nil {
		c.Add(ctx, 1, metric.WithAttributes(attrs(ev.Attrs, true)...))
	}
	switch ev.Name {
	case "keywire.conn.up", "keywire.conn.down":
		if o.connections != nil {
			n := int64(1)
			if ev.Name == "keywire.conn.down" {
				n = -1
			}
			o.connections.Add(ctx, n, metric.WithAttributes(labels(ev.Attrs, "route", "transport", "role")...))
		}
	case "keywire.stream.begin", "keywire.stream.end", "keywire.stream.service":
		if o.streams != nil {
			a := labels(ev.Attrs, "service", "side")
			n := int64(1)
			if ev.Name == "keywire.stream.end" {
				n = -1
			}
			if ev.Name == "keywire.stream.service" {
				old := []attribute.KeyValue{attribute.String("service", "unknown"), a[1]}
				o.streams.Add(ctx, -1, metric.WithAttributes(old...))
			}
			o.streams.Add(ctx, n, metric.WithAttributes(a...))
		}
		if ev.Name == "keywire.stream.end" {
			a := metric.WithAttributes(labels(ev.Attrs, "service")...)
			if o.credit != nil {
				o.credit.Add(ctx, max(0, duration(ev.Attrs, "wait_credit")), a)
			}
			if o.queue != nil {
				o.queue.Add(ctx, max(0, duration(ev.Attrs, "wait_queue")), a)
			}
		}
	case "keywire.stream.wait":
		if d := duration(ev.Attrs, "waited"); d > .010 && o.longWait != nil {
			o.longWait.Record(ctx, d, metric.WithAttributes(labels(ev.Attrs, "service", "for")...))
		}
	}
}

// eventRoot suppresses routine stream lifecycle events only when there is no
// recording span to attach them to. Metrics are recorded independently.
func eventRoot(ev observe.Event) bool {
	switch ev.Name {
	case "keywire.stream.begin", "keywire.stream.service":
		return false
	case "keywire.stream.end":
		var how string
		var waiting bool
		for _, a := range ev.Attrs {
			switch a.Key {
			case "how":
				how = a.Value.AsString()
			case "waiting":
				waiting = a.Value.AsBool()
			}
		}
		return how != "closed" || waiting
	default:
		return true
	}
}

func (o *observer) Inject(ctx context.Context) observe.TraceContext {
	if !o.propagation || !trace.SpanContextFromContext(ctx).IsValid() {
		return observe.TraceContext{}
	}
	carrier := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(ctx, carrier)
	tc := observe.TraceContext{Parent: carrier.Get("traceparent"), State: carrier.Get("tracestate")}
	if observe.CheckTrace(tc) != nil {
		return observe.TraceContext{}
	}
	return tc
}
func (o *observer) Extract(ctx context.Context, tc observe.TraceContext, from observe.Peer) context.Context {
	if observe.CheckTrace(tc) != nil {
		return ctx
	}
	extracted := propagation.TraceContext{}.Extract(ctx, propagation.MapCarrier{"traceparent": tc.Parent, "tracestate": tc.State})
	sc := trace.SpanContextFromContext(extracted)
	if !sc.IsValid() {
		return ctx
	}
	if o.remoteParent(from) {
		return context.WithValue(extracted, remoteLinkKey{}, trace.SpanContext{})
	}
	return context.WithValue(ctx, remoteLinkKey{}, sc)
}

var _ observe.Observer = (*observer)(nil)
var _ observe.EventFilter = (*observer)(nil)
