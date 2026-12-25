package otel

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/observe"
	api "go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

type fixture struct {
	o        observe.Observer
	exporter *tracetest.InMemoryExporter
	reader   *sdkmetric.ManualReader
	tp       *sdktrace.TracerProvider
	mp       *sdkmetric.MeterProvider
}

func setup(t *testing.T, opts ...Option) fixture {
	t.Helper()
	e := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(e))
	r := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(r))
	opts = append([]Option{WithTracerProvider(tp), WithMeterProvider(mp)}, opts...)
	t.Cleanup(func() {
		if err := tp.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
		if err := mp.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return fixture{New(opts...), e, r, tp, mp}
}
func (f fixture) metrics(t *testing.T) map[string]metricdata.Metrics {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := f.reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	out := make(map[string]metricdata.Metrics)
	for _, s := range rm.ScopeMetrics {
		for _, m := range s.Metrics {
			out[m.Name] = m
		}
	}
	return out
}
func attr(as []attribute.KeyValue, key string) attribute.Value {
	for _, a := range as {
		if string(a.Key) == key {
			return a.Value
		}
	}
	return attribute.Value{}
}
func TestSpansAndDurations(t *testing.T) {
	f := setup(t)
	for c := observe.ClassError; c <= observe.ClassUnknown; c++ {
		t.Run(c.String(), func(t *testing.T) {
			as := []observe.Attr{observe.MS("kind", "query"), observe.S("name", "private-route"), observe.B("flag", true), observe.I("rows", 3), observe.D("wait", time.Second)}
			ctx, end := f.o.Start(context.Background(), observe.Op{Name: "state.request", Attrs: as})
			as[0] = observe.MS("kind", "mutated")
			f.o.Event(ctx, observe.Event{Name: "state.batch"})
			end(observe.End{Class: c, Detail: "application-code", Err: errors.New("secret error text"), Attrs: []observe.Attr{observe.MS("kind", "command"), observe.MB("guest", true)}})
			spans := f.exporter.GetSpans()
			s := spans[len(spans)-1]
			if s.Name != "state.request" || attr(s.Attributes, "keywire.class").AsString() != c.String() || attr(s.Attributes, "keywire.detail").AsString() != "application-code" {
				t.Fatal(s)
			}
			if attr(s.Attributes, "wait").AsInt64() != int64(time.Second) || !attr(s.Attributes, "flag").AsBool() || attr(s.Attributes, "rows").AsInt64() != 3 {
				t.Fatal(s.Attributes)
			}
			want := codes.Error
			if c == observe.ClassOK || c == observe.ClassCanceled {
				want = codes.Unset
			}
			if s.Status.Code != want || (want == codes.Error && s.Status.Description != c.String()) || len(s.Events) != 0 {
				t.Fatal(s.Status, s.Events)
			}
		})
	}
	m := f.metrics(t)["state.request.duration"]
	if m.Unit != "s" {
		t.Fatal(m.Unit)
	}
	h := m.Data.(metricdata.Histogram[float64])
	if len(h.DataPoints) != 12 {
		t.Fatal(h)
	}
	for _, p := range h.DataPoints {
		if p.Count != 1 || p.Sum < 0 || p.Attributes.Len() != 3 {
			t.Fatal(p)
		}
		k, _ := p.Attributes.Value("kind")
		if k.AsString() != "command" {
			t.Fatal(p)
		}
	}
}
func TestErrorTextAndBatch(t *testing.T) {
	f := setup(t, WithErrorText(true), WithBatchEvents(true))
	if !observe.Wants(f.o, "state.batch") || observe.Wants(f.o, "other") {
		t.Fatal("event filter")
	}
	ctx, end := f.o.Start(context.Background(), observe.Op{Name: "store.update"})
	f.o.Event(ctx, observe.Event{Name: "state.batch", Attrs: []observe.Attr{observe.I("rows", 4)}})
	end(observe.End{Class: observe.ClassError, Err: errors.New("opted in")})
	s := f.exporter.GetSpans()[0]
	if len(s.Events) != 2 || s.Events[0].Name != "state.batch" || attr(s.Events[1].Attributes, "exception.message").AsString() != "opted in" {
		t.Fatal(s.Events)
	}
	if _, ok := f.metrics(t)["state.batch.count"]; ok {
		t.Fatal("unlisted event counter")
	}
}
func TestRootsLinksAndContext(t *testing.T) {
	f := setup(t)
	type key struct{}
	base, cancel := context.WithTimeout(context.WithValue(context.Background(), key{}, "value"), time.Minute)
	defer cancel()
	parent, pe := f.o.Start(base, observe.Op{Name: "state.serve"})
	root, re := f.o.Start(parent, observe.Op{Name: "state.authorize.callback", Root: true, Links: []context.Context{parent, context.Background()}})
	if root.Value(key{}) != "value" {
		t.Fatal("lost value")
	}
	a, _ := base.Deadline()
	b, _ := root.Deadline()
	if a != b {
		t.Fatal("lost deadline")
	}
	cancel()
	if !errors.Is(context.Cause(root), context.Canceled) {
		t.Fatal("lost cancellation")
	}
	re(observe.End{Class: observe.ClassOK})
	pe(observe.End{Class: observe.ClassOK})
	s := f.exporter.GetSpans()[0]
	if s.Parent.IsValid() || len(s.Links) != 1 || !s.Links[0].SpanContext.Equal(trace.SpanContextFromContext(parent)) {
		t.Fatal(s)
	}
}
func TestPropagation(t *testing.T) {
	for _, role := range []string{"owner", "member", "guest", ""} {
		t.Run("role="+role, func(t *testing.T) {
			f := setup(t, WithPropagation(true))
			parent, pe := f.o.Start(context.Background(), observe.Op{Name: "state.request"})
			tc := f.o.Inject(parent)
			if err := observe.CheckTrace(tc); err != nil {
				t.Fatal(tc, err)
			}
			extracted := f.o.Extract(context.Background(), tc, observe.Peer{Role: role})
			server, se := f.o.Start(extracted, observe.Op{Name: "state.serve"})
			_, ce := f.o.Start(server, observe.Op{Name: "state.handler"})
			ce(observe.End{Class: observe.ClassOK})
			se(observe.End{Class: observe.ClassOK})
			pe(observe.End{Class: observe.ClassOK})
			spans := f.exporter.GetSpans()
			child, s := spans[0], spans[1]
			if child.Parent.SpanID() != s.SpanContext.SpanID() {
				t.Fatal("pending link leaked to child")
			}
			trusted := role == "owner" || role == "member"
			if trusted {
				if !s.Parent.IsRemote() || s.Parent.SpanID() != trace.SpanContextFromContext(parent).SpanID() || len(s.Links) != 0 {
					t.Fatal(s)
				}
			} else if s.Parent.IsValid() || len(s.Links) != 1 || s.SpanContext.TraceID() == trace.SpanContextFromContext(parent).TraceID() {
				t.Fatal(s)
			}
		})
	}
	{
		f := setup(t)
		ctx, end := f.o.Start(context.Background(), observe.Op{Name: "state.request"})
		if f.o.Inject(ctx) != (observe.TraceContext{}) {
			t.Fatal("propagation on by default")
		}
		end(observe.End{Class: observe.ClassOK})
	}
	f := setup(t, WithPropagation(false), WithRemoteParent(func(observe.Peer) bool { return true }))
	ctx, end := f.o.Start(context.Background(), observe.Op{Name: "state.request"})
	defer end(observe.End{Class: observe.ClassOK})
	if f.o.Inject(ctx) != (observe.TraceContext{}) || f.o.Inject(context.Background()) != (observe.TraceContext{}) {
		t.Fatal("propagation disabled")
	}
	tc := observe.TraceContext{Parent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", State: "a=b"}
	if sc := trace.SpanContextFromContext(f.o.Extract(ctx, tc, observe.Peer{Role: "guest"})); !sc.IsRemote() || sc.TraceState().String() != "a=b" {
		t.Fatal(sc)
	}
	if f.o.Extract(ctx, observe.TraceContext{Parent: "bad"}, observe.Peer{}) != ctx {
		t.Fatal("invalid trace changed context")
	}
	// OTel permits longer tracestate than the wire contract, so Inject must
	// validate the serialized context rather than just checking its span IDs.
	state, err := trace.ParseTraceState("a=" + strings.Repeat("x", 256) + ",b=" + strings.Repeat("y", 256))
	if err != nil {
		t.Fatal(err)
	}
	enabled := New(WithTracerProvider(f.tp), WithMeterProvider(f.mp), WithPropagation(true))
	sc := trace.SpanContextFromContext(ctx).WithTraceState(state)
	if enabled.Inject(trace.ContextWithSpanContext(ctx, sc)) != (observe.TraceContext{}) {
		t.Fatal("oversized tracestate injected")
	}
	if enabled.Inject(context.Background()) != (observe.TraceContext{}) {
		t.Fatal("empty context injected")
	}
}
func TestLifecycleAndWaitMetrics(t *testing.T) {
	f := setup(t)
	ctx, end := f.o.Start(context.Background(), observe.Op{Name: "state.serve", Attrs: []observe.Attr{observe.MS("kind", "query")}})
	live := f.metrics(t)["state.inflight"].Data.(metricdata.Sum[int64])
	if live.DataPoints[0].Value != 1 {
		t.Fatal(live)
	}
	emit := func(name string, as ...observe.Attr) { f.o.Event(ctx, observe.Event{Name: name, Attrs: as}) }
	conn := []observe.Attr{observe.MS("route", "direct"), observe.MS("transport", "webrtc"), observe.MS("role", "member"), observe.MB("dialer", true), observe.S("conn", "42")}
	emit("keywire.conn.up", conn...)
	emit("keywire.conn.down", append(conn, observe.MS("reason", "closed"))...)
	// Use local as well as remote to prove reclassification uses the event's
	// side, rather than a hard-coded assumption about the producer.
	for _, side := range []string{"local", "remote"} {
		emit("keywire.stream.begin", observe.S("side", side), observe.MS("service", "unknown"))
		emit("keywire.stream.service", observe.S("side", side), observe.MS("service", "7"))
		emit("keywire.stream.wait", observe.S("service", "7"), observe.MS("for", "credit"), observe.D("waited", 20*time.Millisecond))
		emit("keywire.stream.wait", observe.S("service", "7"), observe.MS("for", "queue"), observe.D("waited", time.Millisecond))
		emit("keywire.stream.end", observe.S("side", side), observe.S("service", "7"), observe.MS("how", "closed"), observe.D("wait_credit", 2*time.Second), observe.D("wait_queue", time.Second))
	}
	for _, name := range counterNames {
		emit(name, observe.MS("kind", "query"), observe.S("peer", "trace-only"))
	}
	emit("keywire.path.change", observe.MS("from", "direct"))
	end(observe.End{Class: observe.ClassOK})
	ms := f.metrics(t)
	for _, name := range []string{"keywire.connections", "keywire.streams", "state.inflight"} {
		s := ms[name].Data.(metricdata.Sum[int64])
		if s.IsMonotonic {
			t.Fatal(name)
		}
		for _, p := range s.DataPoints {
			if p.Value != 0 {
				t.Fatal(name, p)
			}
			want := 2
			if name == "keywire.connections" {
				want = 3
			}
			if name == "state.inflight" {
				want = 1
			}
			if p.Attributes.Len() != want {
				t.Fatal(name, p)
			}
		}
	}
	for _, name := range counterNames {
		s := ms[name+".count"].Data.(metricdata.Sum[int64])
		if !s.IsMonotonic || len(s.DataPoints) != 1 || s.DataPoints[0].Value != 1 || s.DataPoints[0].Attributes.Len() != 1 {
			t.Fatal(name, s)
		}
	}
	for name, want := range map[string]float64{"keywire.stream.wait_credit": 4, "keywire.stream.wait_queue": 2} {
		s := ms[name].Data.(metricdata.Sum[float64])
		if !s.IsMonotonic || s.DataPoints[0].Value != want || s.DataPoints[0].Attributes.Len() != 1 || ms[name].Unit != "s" {
			t.Fatal(name, s)
		}
	}
	h := ms["keywire.stream.long_wait.duration"].Data.(metricdata.Histogram[float64])
	if len(h.DataPoints) != 1 || h.DataPoints[0].Count != 2 || h.DataPoints[0].Sum != .04 || h.DataPoints[0].Attributes.Len() != 2 {
		t.Fatal(h)
	}
	if len(ms) != 11 {
		t.Fatalf("unexpected metrics: %v", ms)
	}
}
func TestSamplingAndConcurrency(t *testing.T) {
	tp := sdktrace.NewTracerProvider(sdktrace.WithSampler(sdktrace.NeverSample()))
	defer func() { _ = tp.Shutdown(context.Background()) }()
	f := setup(t, WithTracerProvider(tp))
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Go(func() {
			ctx, end := f.o.Start(context.Background(), observe.Op{Name: "state.serve", Attrs: []observe.Attr{observe.MS("kind", "query")}})
			f.o.Event(ctx, observe.Event{Name: "state.busy", Attrs: []observe.Attr{observe.MS("limit", "querying")}})
			end(observe.End{Class: observe.ClassBusy})
		})
	}
	wg.Wait()
	ms := f.metrics(t)
	if ms["state.serve.duration"].Data.(metricdata.Histogram[float64]).DataPoints[0].Count != 16 || ms["state.busy.count"].Data.(metricdata.Sum[int64]).DataPoints[0].Value != 16 {
		t.Fatal(ms)
	}
	if ms["state.inflight"].Data.(metricdata.Sum[int64]).DataPoints[0].Value != 0 {
		t.Fatal("unbalanced")
	}
}
func TestFixedInstrumentsAndBounds(t *testing.T) {
	f := setup(t)
	o := f.o.(*observer)
	for _, name := range operationNames {
		_, end := o.Start(context.Background(), observe.Op{Name: name})
		end(observe.End{Class: observe.ClassOK})
	}
	for i := 0; i < 100; i++ {
		_, end := o.Start(context.Background(), observe.Op{Name: fmt.Sprintf("unknown.%d", i)})
		end(observe.End{Class: observe.ClassOK})
	}
	if len(o.durations) != len(operationNames) || len(o.counters) != len(counterNames) {
		t.Fatal("instrument cache grew")
	}
	if len(f.metrics(t)) != len(operationNames)+1 {
		t.Fatal("unexpected instruments")
	}
	as := make([]observe.Attr, maxAttrs+10)
	for i := range as {
		as[i] = observe.MS(fmt.Sprint(i), "value")
	}
	if len(attrs(as, false)) != maxAttrs || len(attrs(as, true)) != maxAttrs {
		t.Fatal("attribute bound")
	}
}
func TestGlobalsReadAtNew(t *testing.T) {
	f := setup(t)
	oldTP, oldMP := api.GetTracerProvider(), api.GetMeterProvider()
	defer api.SetTracerProvider(oldTP)
	defer api.SetMeterProvider(oldMP)
	api.SetTracerProvider(f.tp)
	api.SetMeterProvider(f.mp)
	o := New()
	if api.GetTracerProvider() != f.tp || api.GetMeterProvider() != f.mp {
		t.Fatal("New changed globals")
	}
	_, end := o.Start(context.Background(), observe.Op{Name: "store.read"})
	end(observe.End{Class: observe.ClassOK})
	if len(f.exporter.GetSpans()) != 1 || f.metrics(t)["store.read.duration"].Name == "" {
		t.Fatal("globals not used")
	}
}

func TestEventsWithoutRecordingSpan(t *testing.T) {
	events := []struct {
		event    observe.Event
		exported bool
	}{
		{observe.Event{Name: "keywire.conn.down", Attrs: []observe.Attr{observe.S("conn", "42"), observe.MS("reason", "ping_timeout")}}, true},
		{observe.Event{Name: "keywire.stream.end", Attrs: []observe.Attr{observe.S("stream", "42/3"), observe.MS("how", "reset_remote"), observe.I("reset_code", 17), observe.B("waiting", false)}}, true},
		{observe.Event{Name: "keywire.path.change", Attrs: []observe.Attr{observe.S("from_conn", "42"), observe.S("to_conn", "43")}}, true},
		{observe.Event{Name: "keywire.limit", Attrs: []observe.Attr{observe.MS("limit", "inbox")}}, true},
		{observe.Event{Name: "keywire.stream.begin", Attrs: []observe.Attr{observe.MS("service", "unknown")}}, false},
		{observe.Event{Name: "keywire.stream.service", Attrs: []observe.Attr{observe.MS("service", "7")}}, false},
		{observe.Event{Name: "keywire.stream.end", Attrs: []observe.Attr{observe.MS("how", "closed"), observe.B("waiting", false)}}, false},
		{observe.Event{Name: "keywire.stream.end", Attrs: []observe.Attr{observe.MS("how", "closed"), observe.B("waiting", true)}}, true},
	}
	for _, contextKind := range []string{"background", "nonrecording", "ended", "recording"} {
		t.Run(contextKind, func(t *testing.T) {
			f := setup(t)
			ctx := context.Background()
			var parent trace.Span
			switch contextKind {
			case "nonrecording":
				// A valid, unsampled remote span must not suppress event roots or
				// become their parent under the SDK's default parent-based sampler.
				sc := trace.NewSpanContext(trace.SpanContextConfig{TraceID: trace.TraceID{1}, SpanID: trace.SpanID{1}, Remote: true})
				ctx = trace.ContextWithSpanContext(ctx, sc)
			case "ended", "recording":
				ctx, parent = f.tp.Tracer("test").Start(ctx, "parent")
				if contextKind == "ended" {
					parent.End()
					f.exporter.Reset()
				}
			}
			for _, tc := range events {
				f.o.Event(ctx, tc.event)
			}
			spans := f.exporter.GetSpans()
			if contextKind == "recording" {
				if len(spans) != 0 {
					t.Fatal("events unexpectedly created root spans", spans)
				}
				parent.End()
				spans = f.exporter.GetSpans()
				if len(spans) != 1 || len(spans[0].Events) != len(events) {
					t.Fatal("recording span lost events", spans)
				}
				for i, tc := range events {
					if spans[0].Events[i].Name != tc.event.Name {
						t.Fatal(spans[0].Events[i])
					}
				}
			} else {
				next := 0
				for _, tc := range events {
					if !tc.exported {
						continue
					}
					if next >= len(spans) {
						t.Fatalf("missing exported event %s", tc.event.Name)
					}
					s := spans[next]
					next++
					if s.Name != tc.event.Name || s.Parent.IsValid() || !s.StartTime.Equal(s.EndTime) || len(s.Events) != 0 {
						t.Fatal("expected zero-length root", s)
					}
					for _, a := range tc.event.Attrs {
						if got := attr(s.Attributes, a.Key); got != value(a).Value {
							t.Fatalf("%s attribute %s: got %v want %v", s.Name, a.Key, got, value(a).Value)
						}
					}
				}
				if next != len(spans) {
					t.Fatal("clean lifecycle events exported", spans)
				}
			}
			// Suppression concerns tracing only: lifecycle accounting still runs,
			// and event spans do not introduce operation duration instruments.
			ms := f.metrics(t)
			if _, ok := ms["keywire.streams"]; !ok {
				t.Fatal("suppression dropped lifecycle metrics")
			}
			for name := range ms {
				if strings.HasSuffix(name, ".duration") {
					t.Fatal("event produced duration metric", name)
				}
			}
		})
	}
}
