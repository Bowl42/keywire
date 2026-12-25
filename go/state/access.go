package state

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/stateshared"
)

// QuerySource answers a query: a one-off read of something worked out
// rather than kept.
type QuerySource interface {
	// Query answers args from peer, in at most MaxQueryResult bytes. A
	// *Rejection refuses args.
	Query(ctx context.Context, peer keywire.Peer, args []byte) ([]byte, error)
}

// LogSource serves logs whose entries live outside the Store. After
// appending to a log, its owner calls State.LogChanged; when what a peer
// may see of it changes otherwise, State.ViewsChanged.
type LogSource interface {
	// ReadLog returns entries of log from offset from for peer,
	// contiguous, at most limit, stopping before their bytes exceed
	// maxBytes but at least one if any; none if from is outside
	// [Start, Head). It is asked for every page, so it may show each peer
	// its own view; a *Rejection refuses peer.
	ReadLog(ctx context.Context, peer keywire.Peer, log string, from uint64, limit, maxBytes int) (LogPage, error)
}

// LogPage is entries of a log from one read.
type LogPage struct {
	// Epoch names the log's history; offsets of another are meaningless.
	Epoch [16]byte
	// Start is the first retained offset; Head the next to be appended.
	Start, Head uint64
	Entries     [][]byte
}

// HandleOption sets how a registration is served.
type HandleOption func(*handleOptions)

type handleOptions struct {
	compress bool
	// maxPayload, if set, caps a command's, query's or channel's payload.
	maxPayload int
	hasMax     bool
	admit      Admit
	hasAdmit   bool
	// readTimeout, if set, bounds a command's, query's or channel's
	// payload read once admitted.
	readTimeout    time.Duration
	hasReadTimeout bool
	// deadline, if set, bounds a command, query or channel from its
	// admission to its release.
	deadline    time.Duration
	hasDeadline bool
}

// Compressed has the answers of a log, blob, query or channel
// registration compressed, as Collection.Compress does for rows: only
// what this State sends, on connections that can compress
// (spec/state.md, 5.5). Never use it where answers hold secrets beside
// data a peer can influence.
func Compressed() HandleOption {
	return func(o *handleOptions) { o.compress = true }
}

// WithMaxPayload caps the payload of a command, query (its args) or
// channel open of the registration at n bytes: 1 to the State's
// MaxPayload, or MaxQueryArgs for a query, which is the default. A
// request declaring more is answered too_large before any of its payload
// is read or held (spec/state.md, 5.1).
func WithMaxPayload(n int) HandleOption {
	return func(o *handleOptions) { o.maxPayload, o.hasMax = n, true }
}

// Admit admits a command, query or channel open of route (its name) from
// peer, whose payload declares declaredLen bytes, before any of the
// payload is read or held: once the request passed Access and Authorize,
// and its declared length the registration's cap. An error refuses it, a
// *Rejection with its code and message, any other error as internal;
// none of its payload is read then. release, if not nil, is called
// exactly once: after the handler returns (a channel's once it ended),
// or once the request ends before its handler runs, its payload cut
// short or malformed, its connection lost or its context ended. A
// refusal while the handler runs, Reauthorize's included, releases only
// once the handler has returned. A release returned with an error is
// called at once. ctx ends if the peer goes away, the State closes or the
// request is refused (Reauthorize): a refused request is told only
// forbidden, whatever f returns, and its payload is not waited for.
type Admit func(ctx context.Context, peer keywire.Peer, route string, declaredLen int) (release func(), err error)

// WithAdmit has f admit every command, query or channel open of the
// registration before its payload is read, to bound or meter what peers
// hold the Node to (spec/state.md, 5.1).
func WithAdmit(f Admit) HandleOption {
	return func(o *handleOptions) { o.admit, o.hasAdmit = f, true }
}

// WithReadTimeout bounds the read of the payload of a command, query
// (its args) or channel open of the registration at d, from its
// admission (once its checks passed, if no WithAdmit) to the message's
// last byte, the payload's or a trailer's: 1 s to the State's RequestTimeout, which is the default. A
// payload not read in time ends the request as one cut short: it is
// released, its handler never runs and its stream is reset
// (spec/state.md, 5.1).
func WithReadTimeout(d time.Duration) HandleOption {
	return func(o *handleOptions) { o.readTimeout, o.hasReadTimeout = d, true }
}

// The bounds of WithDeadline.
const (
	minDeadline = time.Second
	maxDeadline = 24 * time.Hour
)

// WithDeadline bounds a command, query or channel of the registration at
// d from its admission (once Admit returned, or once its checks and cap
// passed without WithAdmit) to its release: 1 s to 24 h; absent by
// default. The deadline, admission plus d, bounds the payload's read
// (with the read timeout, whichever ends first), every wait before the
// handler starts, the handler, whose ctx carries it (ctx.Deadline tells
// it, with QueryTimeout for a query, whichever ends first), and the
// sending of the answer, a failure's included: one not sent by the
// deadline is answered timeout, a command's only when it is known to have
// committed nothing under its key, its stream otherwise reset with code
// 1. A request it ends before its handler
// starts is answered timeout, released once, its handler never run; a
// command only when nothing under its key can commit, its stream
// otherwise reset with code 1, its outcome unknown (one whose payload the
// deadline cut, or that waited for another under its key). Once the
// handler runs:
//   - a query's ctx ends, and a query not answered by then is answered
//     timeout, as QueryTimeout answers;
//   - a command's ctx ends: a handler returning an error then commits
//     nothing and is answered timeout, one returning nil commits, the
//     commit not cut; the answer of a command that committed but is not
//     sent by the deadline is withheld, its stream reset with code 1, as
//     a lost answer is: its client learns the outcome by a read-back or
//     a resend;
//   - a channel's ctx ends, and the channel ends with timeout: the
//     deadline caps its life.
//
// The deadline ends at the release, which is called once, after the
// handler returned and the answer was sent (a query's result, a
// command's, a channel's last message) or the request failed, never
// early. No wait or write of the State's holds it past the deadline: an
// answer's write a peer not reading holds on flow control ends there,
// the stream reset with code 1, and the release follows; only a handler
// ignoring its ctx, and a command's commit, can hold it longer. A
// refusal (Reauthorize) still ends the request at once, forbidden;
// whichever of the two comes first decides its end, but a peer refused
// before its timeout is sent is told only forbidden (spec/state.md, 5.1).
func WithDeadline(d time.Duration) HandleOption {
	return func(o *handleOptions) { o.deadline, o.hasDeadline = d, true }
}

func handleOpts(opts []HandleOption) handleOptions {
	var o handleOptions
	for _, f := range opts {
		if f != nil {
			f(&o)
		}
	}
	return o
}

// admission is how a command, query or channel open is admitted before
// its payload is read: its cap, Admit if any, how long its payload's read
// may take, and its deadline from the admission to its release, if any.
type admission struct {
	maxPayload  int
	admit       Admit
	readTimeout time.Duration
	deadline    time.Duration
}

// requestOpts checks opts for a registration of kind whose payloads the
// State bounds at most, and whose payload reads it bounds in time at
// longest: a command (which compress false refuses Compressed for), a
// query or a channel.
func requestOpts(kind string, opts []HandleOption, most int, longest time.Duration, compress bool) (handleOptions, admission, error) {
	o := handleOpts(opts)
	a := admission{maxPayload: most, admit: o.admit, readTimeout: longest}
	if o.compress && !compress {
		return o, a, fmt.Errorf("keywire: Compressed does not apply to a state %s", kind)
	}
	if o.hasMax {
		if o.maxPayload < 1 || o.maxPayload > most {
			return o, a, fmt.Errorf("keywire: a state %s's WithMaxPayload must be 1 to %d", kind, most)
		}
		a.maxPayload = o.maxPayload
	}
	if o.hasAdmit && o.admit == nil {
		return o, a, fmt.Errorf("keywire: a state %s's WithAdmit needs a function", kind)
	}
	if o.hasReadTimeout {
		if o.readTimeout < time.Second || o.readTimeout > longest {
			return o, a, fmt.Errorf("keywire: a state %s's WithReadTimeout must be 1s to %v", kind, longest)
		}
		a.readTimeout = o.readTimeout
	}
	if o.hasDeadline {
		if o.deadline < minDeadline || o.deadline > maxDeadline {
			return o, a, fmt.Errorf("keywire: a state %s's WithDeadline must be %v to %v", kind, minDeadline, maxDeadline)
		}
		a.deadline = o.deadline
	}
	return o, a, nil
}

// streamOpts checks opts for a log or blob registration, which takes
// Compressed only.
func streamOpts(kind string, opts []HandleOption) (handleOptions, error) {
	o := handleOpts(opts)
	if o.hasMax || o.hasAdmit || o.hasReadTimeout || o.hasDeadline {
		return o, fmt.Errorf("keywire: WithMaxPayload, WithAdmit, WithReadTimeout and WithDeadline apply to commands, queries and channels, not state %ss", kind)
	}
	return o, nil
}

type commandReg struct {
	// h, or unlocked for a command registered with HandleUnlocked.
	h        CommandHandler
	unlocked UnlockedHandler
	access   Access
	admission
}

type queryReg struct {
	src      QuerySource
	access   Access
	compress bool
	admission
}

type channelReg struct {
	h        ChannelHandler
	access   Access
	compress bool
	admission
}

type logReg struct {
	src      LogSource
	access   Access
	compress bool
}

type blobReg struct {
	src      BlobSource
	access   Access
	compress bool
}

type sinkReg struct {
	sink   BlobSink
	access Access
}

// registrations are what a State serves beside its collections, fixed
// once its extension is made.
type registrations struct {
	mu       sync.Mutex
	frozen   bool
	commands map[string]*commandReg
	queries  map[string]*queryReg
	channels map[string]*channelReg
	logs     map[string]*logReg
	blobs    map[string]*blobReg
	sinks    map[string]*sinkReg
}

func (r *registrations) init() {
	r.commands, r.queries, r.channels = map[string]*commandReg{}, map[string]*queryReg{}, map[string]*channelReg{}
	r.logs, r.blobs, r.sinks = map[string]*logReg{}, map[string]*blobReg{}, map[string]*sinkReg{}
}

// freeze ends registering, and reports whether any serves guests.
func (r *registrations) freeze() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.frozen = true
	guests := false
	for _, l := range r.logs {
		guests = guests || l.access&Guests != 0
	}
	for _, b := range r.blobs {
		guests = guests || b.access&Guests != 0
	}
	for _, w := range r.sinks {
		guests = guests || w.access&Guests != 0
	}
	for _, c := range r.commands {
		guests = guests || c.access&Guests != 0
	}
	for _, q := range r.queries {
		guests = guests || q.access&Guests != 0
	}
	for _, c := range r.channels {
		guests = guests || c.access&Guests != 0
	}
	return guests
}

var errFrozen = errors.New("keywire: state registrations end once the extension is made")

// add registers under name in m, once, before the extension is made.
func add[T any](s *State, kind, name string, prefix bool, m map[string]T, v T, a Access) error {
	r := &s.reg
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.frozen {
		return errFrozen
	}
	if !prefix && !stateshared.ValidName(name, s.limits.MaxName) || prefix && name != "" && !stateshared.ValidName(name, s.limits.MaxName) {
		return fmt.Errorf("keywire: a state %s name is 1 to %d bytes of UTF-8 with no control character", kind, s.limits.MaxName)
	}
	if err := checkAccess(a, false); err != nil {
		return fmt.Errorf("keywire: state %s %q: %w", kind, name, err)
	}
	if a&Local != 0 && kind != "command" && kind != "query" {
		return fmt.Errorf("keywire: state %s %q: only commands and queries take Local", kind, name)
	}
	if _, dup := m[name]; dup {
		return fmt.Errorf("keywire: state %s %q is registered twice", kind, name)
	}
	m[name] = v
	return nil
}

// Handle registers the handler of command name, for the roles a admits.
// It takes WithMaxPayload, WithAdmit, WithReadTimeout and WithDeadline.
func (s *State) Handle(name string, h CommandHandler, a Access, opts ...HandleOption) error {
	if h == nil {
		return errors.New("keywire: a state command needs a handler")
	}
	_, adm, err := requestOpts("command", opts, s.limits.MaxPayload, s.opts.RequestTimeout, false)
	if err != nil {
		return err
	}
	return add(s, "command", name, false, s.reg.commands, &commandReg{h: h, access: a, admission: adm}, a)
}

// HandleUnlocked registers the handler of command name, for the roles a
// admits, to run outside the State's write transaction (UnlockedHandler):
// for a command whose work takes long, which a CommandHandler would hold
// every other write up for. It shares the names of Handle, and takes the
// same options. At most UnlockedCommanding such commands are in flight at
// once, beside the Commanding others; one more is answered busy, its
// handler not run.
func (s *State) HandleUnlocked(name string, h UnlockedHandler, a Access, opts ...HandleOption) error {
	if h == nil {
		return errors.New("keywire: a state command needs a handler")
	}
	_, adm, err := requestOpts("command", opts, s.limits.MaxPayload, s.opts.RequestTimeout, false)
	if err != nil {
		return err
	}
	return add(s, "command", name, false, s.reg.commands, &commandReg{unlocked: h, access: a, admission: adm}, a)
}

// HandleQuery has src answer the queries named name, for the roles a
// admits. It takes Compressed, WithMaxPayload, WithAdmit,
// WithReadTimeout and WithDeadline.
func (s *State) HandleQuery(name string, src QuerySource, a Access, opts ...HandleOption) error {
	if src == nil {
		return errors.New("keywire: a state query needs a source")
	}
	o, adm, err := requestOpts("query", opts, s.limits.MaxQueryArgs, s.opts.RequestTimeout, true)
	if err != nil {
		return err
	}
	return add(s, "query", name, false, s.reg.queries, &queryReg{src, a, o.compress, adm}, a)
}

// HandleChannel registers the handler of channel name, for the roles a
// admits. It takes Compressed, WithMaxPayload, WithAdmit,
// WithReadTimeout and WithDeadline.
func (s *State) HandleChannel(name string, h ChannelHandler, a Access, opts ...HandleOption) error {
	if h == nil {
		return errors.New("keywire: a state channel needs a handler")
	}
	o, adm, err := requestOpts("channel", opts, s.limits.MaxPayload, s.opts.RequestTimeout, true)
	if err != nil {
		return err
	}
	return add(s, "channel", name, false, s.reg.channels, &channelReg{h, a, o.compress, adm}, a)
}

// HandleLogs serves the logs whose names start with prefix from src, for
// the roles a admits; the longest matching prefix wins. It takes
// Compressed.
func (s *State) HandleLogs(prefix string, src LogSource, a Access, opts ...HandleOption) error {
	if src == nil {
		return errors.New("keywire: state logs need a source")
	}
	o, err := streamOpts("log", opts)
	if err != nil {
		return err
	}
	return add(s, "log", prefix, true, s.reg.logs, &logReg{src, a, o.compress}, a)
}

// HandleBlobs serves the blobs whose names start with prefix from src,
// for the roles a admits; the longest matching prefix wins. It takes
// Compressed.
func (s *State) HandleBlobs(prefix string, src BlobSource, a Access, opts ...HandleOption) error {
	if src == nil {
		return errors.New("keywire: state blobs need a source")
	}
	o, err := streamOpts("blob", opts)
	if err != nil {
		return err
	}
	return add(s, "blob", prefix, true, s.reg.blobs, &blobReg{src, a, o.compress}, a)
}

// HandleBlobWrites has sink keep the blobs the roles a admits write under
// prefix, exactly.
func (s *State) HandleBlobWrites(prefix string, sink BlobSink, a Access) error {
	if sink == nil {
		return errors.New("keywire: state blob writes need a sink")
	}
	return add(s, "blob write", prefix, true, s.reg.sinks, &sinkReg{sink, a}, a)
}

// rejection is the failure a source's *Rejection tells the client, or
// nil if err is none.
func rejection(err error) *failure {
	var rej *Rejection
	if errors.As(err, &rej) && validCode(rej.Code) && validMessage(rej.Message) {
		return &failure{code: rej.Code, msg: rej.Message}
	}
	return nil
}

// longest returns the value of the longest key of m that name starts
// with.
func longest[T any](m map[string]T, name string) (T, bool) {
	best, found := "", false
	for p := range m {
		if (!found || len(p) > len(best)) && strings.HasPrefix(name, p) {
			best, found = p, true
		}
	}
	return m[best], found
}
