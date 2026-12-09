package observe

import (
	"context"
	"log/slog"
	"time"
)

// Log returns an Observer that writes to l why connections and streams
// ended, for an application with no tracing of its own: each
// keywire.conn.down with its reason, each keywire.stream.end but those
// closed gracefully, and each keywire.limit. It writes only the events'
// attributes, which carry no application content: identifiers, keys,
// reasons, sizes and durations. A stream's id is its connection's id, a
// slash and its number, so that a stream cut with its connection is
// explained by that connection's line. Operations are not traced.
func Log(l *slog.Logger) Observer {
	if l == nil {
		panic("observe: Log needs a logger")
	}
	return logObserver{l}
}

type logObserver struct{ l *slog.Logger }

func (o logObserver) Start(ctx context.Context, _ Op) (context.Context, EndFunc) {
	return ctx, func(End) {}
}

func (o logObserver) Event(ctx context.Context, ev Event) {
	switch ev.Name {
	case "keywire.conn.down", "keywire.limit":
	case "keywire.stream.end":
		for _, a := range ev.Attrs {
			if a.Key == "how" && a.Value.AsString() == "closed" {
				return
			}
		}
	default:
		return
	}
	args := make([]any, 0, len(ev.Attrs))
	for _, a := range ev.Attrs {
		args = append(args, slog.Attr{Key: a.Key, Value: a.Value.slog()})
	}
	o.l.InfoContext(ctx, ev.Name, args...)
}

func (o logObserver) Inject(context.Context) TraceContext { return TraceContext{} }

func (o logObserver) Extract(ctx context.Context, _ TraceContext, _ Peer) context.Context {
	return ctx
}

func (v Value) slog() slog.Value {
	switch v.kind {
	case KindInt:
		return slog.Int64Value(v.n)
	case KindDuration:
		return slog.DurationValue(time.Duration(v.n))
	case KindBool:
		return slog.BoolValue(v.n != 0)
	}
	return slog.StringValue(v.s)
}
