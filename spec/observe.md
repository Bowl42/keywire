# Observation

<!-- Source: go/observe/, go/observe.go, go/internal/mux/observe.go, go/state/observe.go, go/state/observe_client.go, go/state/sqlitestore/observe.go, go/otel/. Section 6 is not yet implemented. -->

keywire tells an application what it does, so that the application can
trace and measure it: what a caller waited for and why, over which path a
connection went, how long a State request spent in each phase, how long a
store waited for its locks. keywire depends on no tracing or metrics
library. It reports to an **Observer** the application passes; a separate
module adapts one to OpenTelemetry.

Everything here is API but one wire addition: a State request may carry
the opener's trace context (section 6).

What this measures: elapsed phases as each device sees them. It does not
measure Go scheduler delay or GC (runtime metrics and profiles are the
application's), and a gap between two devices' timestamps is not one-way
latency without synchronised clocks.

## 1. Observer

The types live in `github.com/Bowl42/keywire/go/observe`, a package with
no dependency outside the standard library, which the core, `go/state`
and `go/state/sqlitestore` share.

```go
package observe

// An Observer is told of operations and events. Its methods are called on
// any goroutine, many at once, and must not block or call back into
// keywire.
type Observer interface {
	// Start is called as an operation begins. It returns a non-nil
	// context derived from ctx (keeping its cancellation, deadline and
	// values) under which the operation continues, and a non-nil End
	// function.
	Start(ctx context.Context, op Op) (context.Context, EndFunc)
	// Event records something that happened at an instant.
	Event(ctx context.Context, ev Event)
	// Inject returns ctx's trace context for a request to another
	// device; the zero TraceContext for none.
	Inject(ctx context.Context) TraceContext
	// Extract returns a non-nil context derived from ctx that continues
	// tc, a trace context a peer sent, which has passed section 6's
	// checks. tc is untrusted: it confers no authority, deadline or
	// sampling decision.
	Extract(ctx context.Context, tc TraceContext, from Peer) context.Context
}

type EndFunc func(End)

type Op struct {
	Name  string // a name of sections 2 to 5
	Attrs []Attr
	// Root starts a trace of its own rather than a child of ctx's span
	// (an authorization callback outliving its request, an answerer's
	// WebRTC setup); Links then say what it belongs to.
	Root bool
	// Links are the contexts of related operations this one is not a
	// child of (a shared acquisition's waiters, an authorization
	// callback's request); the Observer may link them.
	Links []context.Context
}

// An EventFilter, if an Observer is one, is asked once, as each option
// taking the Observer is applied, which optional events it wants
// (those marked optional below); others are never built.
// An Observer that is not one gets no optional event.
type EventFilter interface {
	WantsEvent(name string) bool
}

// A Classed error says its outcome class itself, so that an expected
// rollback (a command's outcome already recorded, no room for one) is
// not reported as an error by a package that only sees the error. It
// classifies only a callback's error whose rollback succeeded: a terminal
// failure of the transaction (ErrIndeterminate, a failed COMMIT or
// ROLLBACK) takes precedence, whatever error it wraps. A class outside the
// fixed set is taken as `error`.
type Classed interface {
	error
	Class() Class
}

type End struct {
	Class  Class  // the outcome class, a fixed set (below)
	Detail string // trace-only detail: an application rejection code, a raw reset code, a Failure code; never error text
	Attrs  []Attr // what is known only at the end
	Err    error  // the error, for an Observer that opts in to error text; nil when Class is ok, even after an expected rollback
}

type Event struct {
	Name  string
	Attrs []Attr
}

type Attr struct {
	Key    string
	Value  Value
	Metric bool // one of the operation's metric labels (sections 2 to 5)
}

// Value is a string, an int64, a bool or a duration.
type Value struct{ /* tagged */ }

func String(s string) Value
func Int(v int64) Value
func Bool(v bool) Value
func Duration(d time.Duration) Value
func (v Value) Kind() Kind
func (v Value) AsString() string
func (v Value) AsInt() int64
func (v Value) AsBool() bool
func (v Value) AsDuration() time.Duration

type Peer struct {
	Key  [32]byte
	Role string // "owner", "member", "guest"; empty when unknown
}

type TraceContext struct {
	Parent string // W3C traceparent; empty for none
	State  string // W3C tracestate; empty when Parent is
}
```

**Outcome classes** (`Class`), the only outcome a metric is labelled with:
`ok`, `canceled` (the operation was cancelled; the end attribute
`cause`, metric, says why: `caller` for the caller's context, `race` for
a candidate that lost to another, `closing` for the Network, State or
store closing), `timeout` (a keywire bound),
`refused` (the peer or a policy said no: admission, authorization,
forbidden), `rejected` (an application's handler rejected), `busy` (a
capacity limit), `unreachable`, `transport` (a network or path error),
`protocol` (a malformed or unexpected message), `closed` (the Network,
State or store closed), `unknown` (an outcome keywire cannot know, such as
a command whose answer was lost), `error` (anything else).

Rules:

- **Borrowed arguments.** `Op`, `End`, `Event` and their slices are valid
  only during the call; an Observer that keeps them copies them.
- **Names and keys** are fixed by this document. An attribute listed as
  *metric* takes only its listed values; any other attribute labels spans
  only. A peer key, a State name, a command id, a connection or stream id,
  an application rejection code and a raw reset code are never metric.
- **Nothing private.** No payload, row value, blob byte, secret, invite or
  share token, URL path or query, and no error text except through
  `End.Err`, which the adapter records only when told to (section 7).
  URLs are reduced to scheme, host and port wherever they appear.
- **End once.** For each `Start` that returns, keywire calls its End once
  when the operation terminates or its goroutine unwinds, keeping its
  resources' cleanup ahead of the call. An operation that never ends
  (a handler that never returns) never calls it.
- **Panics.** An Observer's panic is not caught. Observation changes no
  panic semantics of keywire or of an application's handler.
- **No Observer, no cost.** With a nil Observer a reporting point adds no
  allocation, formatting, clock read, goroutine or output: one nil check.
  Two costs remain: each connection's id (an atomic increment), and
  parsing section 6's message when a peer sends one.
- **Identifiers.** Each connection reported has a trace-only attribute
  `conn`, a process-wide counter (decimal; `Conn.ID`, `Stream.ConnID`,
  `Stream.MuxID` in Go) assigned to every connection
  whether or not an Observer is set, so that concurrent, replaced and
  draining connections are told apart, across Networks sharing an
  Observer and for a State whose Observer is not the Network's. A stream's
  `stream` is `conn` + `/` + its mux stream id.
- **Correlation.** An Observer that cannot link spans correlates by the
  `acquisition`, `conn` and `stream` attributes, which are always set
  where listed. `conn` is unique within a process only: an application
  combining several machines' telemetry adds its own process or device
  identity as a resource attribute.
- **Strings.** `service` is always a string: the service number in
  decimal, or `unknown`.

Options taking an Observer, each independently, nil observing nothing:
`keywire.Config.Observer`, `state.Options.Observer`,
`state.ClientOptions.Observer`, `sqlitestore.Options.Observer`.

## 2. Transport (`keywire.Config.Observer`)

Attributes used below: `peer` (remote static key, hex); `route` (metric:
`direct`, `forwarded`, `relayed`, the values of `Path.Kind`); `transport`
(metric: `websocket`, `webrtc`, `stream` for a framed mux stream);
`role` (metric: `owner`, `member`, `guest`, `relay`; absent while a
peer's role is unknown); `dialer` (metric: bool); `endpoint` (scheme://host:port); `via` (the forwarder's key, or the
relay's endpoint); `stage` (metric, per operation).

### 2.1 Connecting

| Name | Spans | Attributes | Classes |
|---|---|---|---|
| `keywire.connect.wait` | one caller waiting for a connection to a peer (`OpenStream`, `OpenExtensionStream`, before any is up); ends when the caller has one or gives up | `peer`, `shared` (bool: it joined an acquisition already running) | `ok`, `canceled`, `unreachable`, `refused`, `closed`, `error` |
| `keywire.connect` | one acquisition, shared by every caller waiting on it, under its own context: every candidate path raced; each `connect.wait` carries its `acquisition` (a counter) and has the acquisition in `Links` | `peer`, `reason` (metric: `open`, `keep` for the peer loop, `upgrade` for a member's peer-to-peer offer, `explicit` for `Connect`), `attempt` (the backoff count since the last success, for `keep`), `delay` (the backoff waited before it), `late` (how much later than scheduled it started) | `ok`, `unreachable`, `refused`, `canceled` (cause `closing`; `caller` for `explicit`, whose caller's context it runs under), `error` |
| `keywire.dial` | one candidate within `keywire.connect`: transport, handshake, admission | `peer`, `route`, `transport`, `endpoint` or `via`, `stage` at the end (metric: `transport`, `handshake`, `admission`) | `ok`, `canceled` (cause `race`: lost to another candidate, not a failure), `transport`, `refused` (as far as known locally: a remote closing a handshake is `transport`), `protocol` (including version), `busy` (a forward refused BUSY), `timeout`, `error` |
| `keywire.rtc` | one WebRTC setup, to the open data channel and its handshake; offerer: a child of the `keywire.dial` or `keywire.connect` that started it; answerer: a `Root`, with the signalling connection's `conn` | `peer`, `side` (metric: `offer`, `answer`); at the end `candidate_local`, `candidate_remote` (metric: `host`, `srflx`, `prflx`, `relay`) of the selected pair, `mapped` (bool: a router mapping was offered as a candidate; not that it was selected) | `ok`, `canceled` (cause `race` or `closing`), `refused`, `busy` (16 setups), `timeout`, `transport` with `stage` (metric: `gather`, `ice`, `channel`, `handshake`), `error` |
| `keywire.accept` | one inbound handshake, from its first message to admission | `route`, `transport`, `peer` once known | `ok`, `transport`, `refused`, `protocol`, `busy`, `timeout`, `error` |
| `keywire.relay.register` | one registration at a relay | `endpoint` | `ok`, `transport`, `refused`, `protocol` (including version), `timeout`, `canceled`, `error` |

`Connect(ctx, url, key)` always dials the URL: it is a `keywire.connect`
with reason `explicit`, with no `connect.wait`.

### 2.2 Connections and forwards

| Event | When | Attributes |
|---|---|---|
| `keywire.conn.up` | a connection is established and kept | `conn`, `peer`, `route`, `transport`, `role`, `dialer`, `via` |
| `keywire.conn.down` | a kept connection ends | `conn` and the same `route`, `transport`, `role` as its `up` (so counts balance), `reason` (metric: `closed` (closed by this side), `remote_closed`, `replaced`, `revoked`, `network_closed`, `idle`, `ping_timeout`, `stalled`, `drained`, `transport`, `protocol`, `error`), `lifetime` |
| `keywire.path.change` | the primary connection to a peer changes | `peer`, `from_conn`, `to_conn` (absent for none), `from` and `to` (metric: route, or `none` when there was or is no connection), `from_transport` and `to_transport` (metric, `none` likewise) |
| `keywire.forward.status` | a Node answers a forward request | `peer` (requester), `target` (absent when refused before the target was read), `status` (metric: `ok`, `not_admitted`, `unreachable`, `busy`, `refused`, the `ForwardStatus` names) |

| Name | Spans | Attributes | Classes |
|---|---|---|---|
| `keywire.forward` | at a Node, one forward it carries, from `OK` to the end of the pipe | `peer`, `target`; at the end `bytes_in`, `bytes_out` | `ok` (closed), `transport` (reset), `refused` (revoked), `closed`, `error` |

A connection's `reason` is its first terminal cause, recorded where it
arises (the local close, the replacement, the revocation, the Network's
close, the idle timer, the failed ping, the stall, the drain, the
transport's error), never inferred from the generic error the connection
ends with; the first cause recorded wins a race.

### 2.3 Streams

| Name | Spans | Attributes | Classes |
|---|---|---|---|
| `keywire.stream.open` | `OpenStream` / `OpenExtensionStream`, from the call until the stream and its opening prefix are queued locally: includes `connect.wait` and any wait for connection send credit. Success does not mean the peer's service took the stream | `peer`, `service` (metric), `stream` at the end | `ok`, `busy` (MaxStreams), `refused` (not an extension, self), `unreachable`, `closed`, `canceled`, `timeout`, `error` |

| Event | When | Attributes |
|---|---|---|
| `keywire.stream.begin` | a mux stream is created, either side, whatever the API call around it does later | `stream`, `peer`, `side` (metric: `local`, `remote`), `service` (metric) when known, else `unknown` (an inbound stream names its service only with its first bytes) |
| `keywire.stream.service` | an inbound stream's service becomes known | `stream`, `side` (`remote`), `service` (metric) |
| `keywire.stream.end` | it is removed, however it ended, its connection's end included | `stream`, `side`, `service` as last known (`unknown` if never), `how` (metric: `closed`, `reset_local`, `reset_remote`, `conn_ended`), `reset_code` (trace-only: the raw code), `reset_class` (metric: `0`, `1`, `other`), `lifetime`, `bytes_in`, `bytes_out`, `wait_credit`, `wait_queue`, `waiting` (below) |
| `keywire.stream.wait` | a write's wait that lasted over 10 ms, as it ends (shorter ones only add to the totals) | `stream`, `service`, `for` (metric: `credit`, `queue`), `waited` |
| `keywire.limit` | a bound refused something | `limit` (metric: a `Limits` field name, or `forward_conn`, `forward_node`, `rtc_setups`, `inbox`), `peer` |

Stream writes are not operations. A write's waits are reported as each
ends: `credit` for stream or connection send credit (an ordinary write,
a compressed write's reservation), `queue` for a compressed stream's
queue, which itself may be held up by credit: the two may overlap and are
not exclusive shares of a write's time. Every completed wait adds to the
stream's totals; one over 10 ms is also reported as it ends, so that a
long-lived stream's stalls show while it lives. The
totals at `stream.end` are those of waits completed before the stream was
removed. A wait that ends only when the removal wakes its writer is not
counted anywhere: the totals are final when `stream.end` is reported.
**Limitation:** so the wait that stalled a stream until it was reset or
its connection torn down is missing from its totals, which are
completed-before-removal waits, not total stall time. `stream.end` adds
`waiting` (bool: a writer was still waiting at removal) so such a stream
is visible. The
opening prefix's wait for connection credit comes before a stream exists
and is part of `keywire.stream.open`. Waits that have not ended are not
reported, and a socket write's own stall is not told apart from a credit
wait in this version.

## 3. State (`state.Options.Observer`, `state.ClientOptions.Observer`)

Attributes used below: `conn` and `stream` (section 1), on every State
operation once its stream exists, whichever Observer reports it, and
absent only for a Client whose Opener gives a stream without them; `peer`; `kind` (metric: a request body name of
spec/state.md 5.2, `info`, `subscribe`, `subscribe_log`, `read_log`,
`command`, `read_outcome`, `query`, `read_blob`, `write_blob`,
`open_channel`, `sync_open`); `name` (the route, collection, log, blob or
channel); `command_id` (hex); `guest` (metric: bool).

### 3.1 Client

| Name | Spans | Attributes | Classes |
|---|---|---|---|
| `state.request` | one client call, to its answer, its stream's end or its context's end | `peer` when the Opener knows it, `kind`, `name`, `command_id`; at the end `bytes` for a blob | `ok`, `rejected` (Detail: the rejection code), `refused`, `busy`, `timeout`, `protocol` (including version), `unknown` (`ErrOutcomeUnknown`), `transport` (reset), `canceled`, `error` |

A subscription's `state.request` ends when the application's first
`Next` returns the first batch (Go reads it then, not before: the span
includes the time the application took to call `Next`), or when the
subscription ends before that. A channel's ends with `channel_opened`.
Its life is then:

| Name | Spans | Attributes | Classes |
|---|---|---|---|
| `state.stream` | a subscription, log subscription or channel, from the end of its `state.request` to its end; client and server alike, linked to its `state.request` or `state.serve` | `peer`, `kind`, `name`; at the end `batches`, `rows` (subscribe), `entries` (logs), `messages` (channel), `bytes` | `ok` (ended by either side), `canceled`, `timeout`, `refused` (a revocation), `transport`, `protocol`, `error` |

| Event | When | Attributes |
|---|---|---|
| `state.batch` | optional: each batch or channel message | `kind`, `rows` or `entries`, `bytes` |

The client's outbound `sync_open` is reported through
`state.Options.Observer` (it does not go through a Client).

### 3.2 Server

| Name | Spans | Attributes | Classes |
|---|---|---|---|
| `state.receive` | from the State's serving of a stream it was handed (where RequestTimeout starts) to the request parsed, its head for a command, query or channel open: the peer's sending, and local dispatch and parsing | `peer`, `guest`; at the end `kind`, `name`, `trace` (bool) | `ok`, `timeout`, `protocol`, `transport` |
| `state.serve` | from the parsed request to its final answer, reset or cleanup | `peer`, `guest`, `kind`, `name`, `command_id` | as `state.request`, and `withheld` as Detail for a committed command whose answer was not sent |

Children of `state.serve`, each present only when the request went
through it:

| Name | Spans | Classes |
|---|---|---|
| `state.authorize` | one authorization check as the request waits for it: `queued` (time waiting for an Authorizing slot, as an end attribute), then the callback; the request's wait ends at AuthorizeTimeout even if the callback runs on | `ok`, `refused`, `busy` (AuthorizeQueue), `timeout` |
| `state.authorize.callback` | the application's `Authorize` callback, to its return, even past the request's timeout; a `Root` with its `state.authorize` in `Links` | `ok`, `refused`, `error` (panic included) |
| `state.admit` | the registration's `Admit` | `ok`, `rejected`, `error` |
| `state.payload` | reading the payload after admission | `ok`, `timeout`, `transport`, `protocol`, `refused` |
| `state.key` | a command waiting for another run in flight under the same peer, id and digest; its class is the wait's, not the command's (an `ok` wait may still leave the outcome unknown) | `ok`, `timeout`, `canceled` |
| `state.update` | one State transaction: `wait` (time waiting for the State's update lock, as an end attribute), the store's transaction (section 5) with the handler in it, and the publication of its writes; `purpose` (metric: `command`, `rejection` for a rejected command's second transaction recording it, `merge`, `purge` for shared tombstones past retention, `update` for an application's own); a command finding its outcome already recorded ends `ok` with `replayed` true, and one finding no room for an outcome ends `busy`, not `error` | `ok`, `rejected`, `busy`, `error`, `unknown` (indeterminate commit) |
| `state.handler` | the application's command, query or channel handler | `ok`, `rejected`, `error`, `timeout` (the route's deadline) |
| `state.answer` | writing the answer, including its wait for authorization revisions to be checked | `ok`, `refused`, `transport`, `timeout` |

Capacity refusals are events, not waits: Querying, Reading, Writing,
Commanding and ChannelsPerConn refuse at once with `busy`.

| Event | When | Attributes |
|---|---|---|
| `state.busy` | a request or exchange refused for capacity | `limit` (metric: `querying`, `reading`, `writing`, `commanding`, `channels_per_conn`, `outcomes`, `authorize_queue`, `syncs_per_conn`), `kind` |
| `state.refused` | a request refused by Access or authorization | `kind`, `stage` (metric: `owner`, `access`, `authorize`, `recheck`), `guest` |

`store.update` and a command's `state.handler` are both children of
`state.update`. The State calls the store with `state.update`'s context,
and inside the transaction's callback derives the handler's context from
that same context, reapplying the handler's absolute deadline (the
route's) and its cancellation with their causes, so that cancellation
and `context.Cause` behave exactly as now; no context is grafted from
another's values. The handler then runs with the context `state.handler`
returned, so an application's own spans in a handler are its children
and, through section 6, part of the opener's trace. A query's or
channel's handler is a child of `state.serve`. Tests check
`context.Cause`, the deadline and a child context's cancellation in the
handler, with and without an Observer.

### 3.3 Upkeep and sync

| Name | Spans | Attributes | Classes |
|---|---|---|---|
| `state.outcomes.drop` | dropping expired outcomes when outcome capacity is reached (at most 64 a pass) | at the end `dropped` | `ok`, `error` |
| `state.sync` | one shared anti-entropy exchange with a peer that started (one refused for SyncsPerConn is a `state.busy`) | `peer`, `side` (metric: `opener`, `responder`), `trigger` (metric: for the responder `request`; for the opener the first of `connect`, `change`, `round` among the asks it coalesced), `triggers` (trace-only: every ask coalesced, as a comma-separated set); at the end `sent`, `received`, `merged`, `purged` (tombstones past retention) | `ok`, `refused`, `busy`, `timeout`, `transport`, `protocol`, `error` |

An exchange's merge is a `state.update` child (`purpose` `merge`), and
its purge of tombstones past retention, which goes to the store
directly under the State's update lock, a `state.update` with `purpose`
`purge`. Owned-row tombstone
compaction happens inside an update and reports as its attribute
`compacted`.

## 4. Logs, queries, blobs

Their client and server requests are the `state.request` and
`state.serve` of section 3. Blob requests add, at the end: `bytes`,
`chunks`, `from` (the resumed offset), `wait_idle` (the longest wait
between chunks).

## 5. Store (`sqlitestore.Options.Observer`)

| Name | Spans | Attributes | Classes |
|---|---|---|---|
| `store.update` | one `Update`, from the call to its return | at the end `write_wait` (waiting for the store's write mutex), `pool_wait` (acquiring a database connection), `begin` (`BEGIN IMMEDIATE`, which includes the driver's busy wait), `run` (load, the function, save), `finish` (`COMMIT` or `ROLLBACK`), and `action` (metric: `commit`, `rollback`) only once `BEGIN` succeeded. The phases do not sum to the span: the connection check and cleanup are in neither | `ok`, `rejected` (the function's rejection, rolled back), `busy` (by `Options.Busy`, below), `canceled`, `closed`, `unknown` (indeterminate: the store must be reopened), `error` |
| `store.read` | one read method of the store: `op` (metric) `rows` for `ReadRows`, `outcome` for `Outcome`, `usage` for `Usage`; reads inside an update are part of it | at the end `returned` (rows returned, for `rows`) | `ok`, `canceled`, `closed`, `error` |

`sqlitestore.Options.Busy func(error) bool`, optional, says whether a
driver's error is SQLite's busy; sqlitestore accepts any `database/sql`
driver and never classifies by error text. Without it, such an error is
`error`.

Phases are end attributes, not child spans: one span per transaction,
not per statement. `store.update` is a child of `state.update` through the
context: `Store.Update` gains no parameter, the context it is called with
already carries the span. A store of the application's own
(`state.Store`) reports nothing unless it does so itself.

## 6. Trace context on State requests (wire)

A change to spec/state.md 5.1 to 5.3, at version **1**: before 1.0, a
Network's devices are updated together rather than told apart (section 10).

A new body in `Envelope`:

```proto
// The opener's trace context: at most one, before its request.
TraceContext trace = 36;

message TraceContext {
  // W3C traceparent, version 00: exactly 55 bytes.
  string parent = 1;
  // W3C tracestate: absent, or 1 to 512 bytes.
  string state = 2;
}
```

**Order.** The opener may send one `trace` Envelope as its first message,
with `version`; its request follows as the second message, without
`version`. Without a `trace`, the exchange is as before. Anything else
resets the stream with code 0: a `trace` from the responder, a `trace`
anywhere but first, a second one, a second message that is not a request,
or a request that carries `version` after a `trace`. A responder never
waits to learn that a `trace` is not followed: the stream ending, a reset,
the deadline below or an invalid next message ends it.

**Reading.** The responder checks the first message's length against its
frame bound and reads the Envelope's `version` before anything else, as
now: another version is answered `Failure{version}`
without reading the rest. Then, if the next tag is field 36:

- the Envelope's length must be at most **578** bytes (version 2, tag 2,
  length 2, `parent` 57, `state` 515), else it resets with code 0 before
  allocating or reading the rest;
- nested lengths are checked before any copy, and decoding is as strict as
  for every Envelope (one occurrence of each field, ascending order,
  shortest varints, no default value written, no unknown field);
- then the request is read as a first message is (5.1), its head read in
  the same way but with `version` forbidden instead of required (a head
  reader with an explicit mode for each, decoding as strictly).

One deadline covers both: RequestTimeout from the service byte to the
request (its head for a command, query or channel open); a `trace` does
not restart it. The payload's read timeout and the route's deadline start
at admission, as now.

**Checks**, any failure resetting with code 0, the responder applying them
whether or not it has an Observer:

- `parent` is `00-` + 32 + `-` + 16 + `-` + 2 lowercase hex digits,
  55 bytes, the trace id and the parent id not all zeros. A traceparent of
  another version is refused: a later version comes with a later State.
- `state`, present only with `parent`, is 1 to 512 bytes: at most 32
  list members separated by `,`, with optional spaces and tabs around
  each, each `key=value` as in W3C Trace Context Level 1, 3.3.1; no key
  repeats.

A malformed trace context refuses the request, as any malformed field
does: every input is checked strictly. This puts tracing in a request's
path; an opener avoids it by checking its own (below).

**Sending.** A client sends `trace` only if its Observer's `Inject`
returns a `Parent`. It checks `Parent` and `State` as above first; if
either fails, it omits the `trace` and sends the request alone, as
without one. Only as a request's first message, `sync_open` included; never on answers,
later messages or other services. Nothing is sent without an Observer.

**Receiving.** With an Observer, the responder passes it to `Extract`
with the peer before `state.serve` starts; without one, it drops it. A
guest's is accepted alike and is untrusted (section 1); accepting one
changes nothing else a guest may do (a guest still may not `sync_open`).

**Implementations.** Go, TypeScript and Rust accept and check it as
responders; Go sends it as an opener; TypeScript and Rust send none until
they have an Observer of their own. `testdata/vectors/state` gains the
encoding and the refusals.

Applications carry trace context in their own extension protocols
themselves; keywire adds nothing to mux streams.

## 7. OpenTelemetry adapter (`go/otel`)

A Go module of its own, `github.com/Bowl42/keywire/go/otel`, the only one
importing OpenTelemetry: `go.opentelemetry.io/otel`, `otel/trace`,
`otel/metric`, `otel/propagation`, the API only, no SDK or exporter.

```go
func New(opts ...Option) observe.Observer

func WithTracerProvider(trace.TracerProvider) Option // default otel.GetTracerProvider(), read at New
func WithMeterProvider(metric.MeterProvider) Option  // default otel.GetMeterProvider(), read at New
func WithPropagation(bool) Option                    // send trace context on State requests; default true
func WithRemoteParent(func(observe.Peer) bool) Option // which peers' trace context becomes the parent; others' becomes a link on a new root; default: members and owners
func WithErrorText(bool) Option                      // record End.Err's text on spans; default false
func WithBatchEvents(bool) Option                    // want state.batch events; default false (the adapter is an EventFilter)
```

- Each operation is a span of its name, with its attributes, `Class` as
  `keywire.class`, `Detail` as `keywire.detail`; a class other than
  `ok` and `canceled` sets the span status to error with the class as its
  description.
- Each operation records its duration in a histogram `<name>.duration`
  (seconds), labelled only with its metric attributes and `class`.
  Events make metrics only as listed here: `keywire.limit`,
  `state.busy`, `state.refused` and `keywire.forward.status` are counters
  `<name>.count` by their metric attributes; the lifecycle events drive
  the live counts below; the others are span events only.
- Live counts, independent of sampling: `keywire.connections` (up-down,
  by `route`, `transport`, `role`) from `conn.up`/`conn.down`;
  `keywire.streams` (by `service`, `side`) from `stream.begin`/`end`;
  `state.inflight` (by `kind`) from `state.serve`'s start and end.
- Stream waits: `keywire.stream.wait` events feed the histogram
  `keywire.stream.long_wait.duration` (seconds, by `service` and `for`;
  waits over 10 ms only) as they
  come; `keywire.stream.end`'s totals feed the counters
  `keywire.stream.wait_credit` and `keywire.stream.wait_queue` (seconds,
  by `service`; completed-before-removal waits) when the stream ends.
- An event whose context carries a recording span is an event of that
  span. One whose context carries none (connection and mux events come
  from keywire's own goroutines) is a zero-length root span of its own,
  named as the event, with its attributes; except
  `keywire.stream.begin` and `keywire.stream.service`, which only drive
  counts, and a clean `keywire.stream.end` (`how` `closed`, `waiting`
  false), so that a trace keeps every connection's end and every reset
  or stalled stream without a span per stream.
- `keywire.streams` moves a stream from `unknown` to its service when
  `keywire.stream.service` comes, so begin and end balance.
- `Inject`/`Extract` use the W3C TraceContext propagator. `Inject` returns
  nothing with propagation off or for a context without a valid span.
- It registers nothing global.

## 8. Tests

- Each operation and event: a recording Observer sees it with its
  attributes and class, for success and each listed failure, including
  cancellation and a lost race; End exactly once, checked across each
  package's whole test run.
- No Observer: the reporting points add no allocation (the difference
  with and without the code path, over a connect, a stream open, a
  command and a store update).
- No attribute carries a payload, token, URL path or query, or error
  text: a check over every attribute recorded in the test run. Metric
  attributes take only their listed values; `Detail` never reaches a
  metric.
- Shared acquisition: two callers, one cancelled, the acquisition goes on;
  each `connect.wait` links to the one `connect`.
- Stream lifecycle: an open that creates no mux stream emits no
  lifecycle event; every created stream has a balanced begin and end,
  even if the API call around it fails, including inbound streams and a
  connection's teardown.
- Classed errors: a command replayed from its recorded outcome, and one
  finding no room, report `ok` (replayed) and `busy` at `store.update` as
  at `state.update`, never `error`.
- State phases: an authorization queued, timing out while its callback
  runs on; a duplicate command's key wait; capacity refusals as events; a
  committed command whose answer is withheld; a rejected command's two
  updates.
- sqlitestore: a write blocked on another connection's lock shows in
  `begin`, blocked on the write mutex in `write_wait`, on a full pool in
  `pool_wait`.
- Trace context: the vectors in Go, TypeScript and Rust; a declared
  oversize `trace` refused before allocation; a trickled `trace` hitting
  the one deadline; a second head parsed without version; unknown fields
  and default encodings refused; a command's payload never allocated
  before admission; Go to Go a handler's span a child of the client's;
  an untrusted guest's context a link, not a parent; the interop suites
  send a traced request from Go to the TypeScript and Rust responders.
- The adapter: spans, histograms and counters against the OpenTelemetry
  SDK's in-memory exporter and reader (a test dependency only).

## 9. Order of work

1. `observe` and the local reporting points, Go: transport, State,
   sqlitestore; `go/otel`.
2. The trace message, in Go, TypeScript and Rust together, with vectors
   and interop.

## 10. Decisions

- **No OpenTelemetry in the core.** The core, `go/state` and sqlitestore
  depend on `observe` only. OpenTelemetry's API brings modules of its own
  and moves on its own schedule; an application without it carries none,
  and one with another system writes an Observer.
- **Metrics take classes, not codes.** Application rejection codes and
  reset codes are unbounded; they label spans only.
- **Phases as attributes where they are sequential and short** (store
  transactions, stream waits); spans where callers wait on them or they
  nest application code. No span per frame, statement or chunk.
- **A separate `trace` message, not a field.** Envelope fields come in
  ascending order and a request body ends its Envelope (state.md 5.1); no
  field number before the request bodies is free. A message of its own
  keeps every existing body and number.
- **Version 1.** Before 1.0 a Network's devices are updated together,
  as for blob trees; an older responder refuses a `trace` as malformed
  (reset, code 0), so an application turns propagation on once every
  device it calls runs this version.
- **Strict trace context.** A malformed one refuses the request, as any
  malformed field does, and an opener checks its own before sending.
- **No trace context on mux streams.** An extension's protocol is the
  application's, and so is where it carries a trace.
