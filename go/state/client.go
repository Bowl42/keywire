package state

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statepb"
	"github.com/openvandra/keywire/go/internal/statewire"
	"github.com/openvandra/keywire/go/observe"
)

// ClientOptions configure a Client. A zero field takes its default.
type ClientOptions struct {
	// Observer reports client operations; nil disables observation.
	Observer observe.Observer
	Service  uint8 // DefaultService if 0
	// Limits bound what the Client takes; zero fields take defaults.
	Limits Limits
	// RequestTimeout bounds opening each request's stream (10 s).
	RequestTimeout time.Duration
}

// Opener opens a stream of an extension service to one device. A
// *keywire.Conn is one, bound to that connection (a guest's to a Node);
// ForPeer gives one for a device of a Network, choosing the best
// connection for each stream. A Client passes no options: its streams are
// never compressed.
type Opener interface {
	OpenExtensionStream(ctx context.Context, service byte, opts ...keywire.StreamOption) (*keywire.Stream, error)
}

// ForPeer is an Opener for the device with key, through n: each stream goes
// over n's best connection to it at the time, connecting first if there
// is none, so a Client over it follows the device across path changes
// and reconnections. n must declare an extension of the Client's service
// (a State's Extension, which may declare no collections); the device
// must serve it.
func ForPeer(n *keywire.Network, key keywire.Key) Opener { return peer{n, key} }

type peer struct {
	n   *keywire.Network
	key keywire.Key
}

func (p peer) OpenExtensionStream(ctx context.Context, service byte, opts ...keywire.StreamOption) (*keywire.Stream, error) {
	return p.n.OpenExtensionStream(ctx, p.key, service, opts...)
}

// Client makes requests of another device's State, opening a stream for
// each through its Opener. It has no outbox: a request whose stream
// fails is not sent again.
type Client struct {
	observer observe.Observer
	batch    bool
	c        Opener
	service  uint8
	limits   Limits
	frame    int
	dec      *statewire.Decoder
	timeout  time.Duration

	mu     sync.Mutex
	frames map[<-chan struct{}]int
}

// NewClient is a Client opening its streams with c: ForPeer for a device of
// a Network, or a guest's connection to a Node.
func NewClient(c Opener, o ClientOptions) (*Client, error) {
	if c == nil {
		return nil, errors.New("keywire: a state Client needs an Opener")
	}
	if o.Service == 0 {
		o.Service = DefaultService
	}
	if o.Service < keywire.FirstExtensionService {
		return nil, fmt.Errorf("keywire: state ClientOptions.Service must be %d to 255", keywire.FirstExtensionService)
	}
	if err := duration("RequestTimeout", &o.RequestTimeout, 10*time.Second, time.Second, 5*time.Minute); err != nil {
		return nil, err
	}
	l, err := o.Limits.WithDefaults()
	if err != nil {
		return nil, err
	}
	frame, err := frameBound(l, nil)
	if err != nil {
		return nil, err
	}
	return &Client{observer: o.Observer, batch: observe.Wants(o.Observer, "state.batch"), c: c, service: o.Service, limits: l, frame: frame, timeout: o.RequestTimeout,
		frames: make(map[<-chan struct{}]int),
		dec:    statewire.NewDecoder(statewire.Counts{PageEntries: l.PageEntries, MaxCollections: l.MaxCollections})}, nil
}

// open opens a stream and sends req on it.
func (cl *Client) open(ctx context.Context, req *statepb.Envelope) (*conv, error) {
	octx, cancel := context.WithTimeout(ctx, cl.timeout)
	defer cancel()
	// Streams whose answers may be compressed ask for compression: the
	// Node compresses only what its declarations say. The request and
	// everything else this side sends go plain.
	var opts []keywire.StreamOption
	switch req.GetBody().(type) {
	case *statepb.Envelope_Subscribe, *statepb.Envelope_SubscribeLog, *statepb.Envelope_ReadLog,
		*statepb.Envelope_ReadBlob, *statepb.Envelope_Query, *statepb.Envelope_OpenChannel,
		*statepb.Envelope_SubscribeFeed, *statepb.Envelope_ReadFeed:
		opts = append(opts, keywire.WithCompression())
	}
	st, err := cl.c.OpenExtensionStream(octx, cl.service, opts...)
	if err != nil {
		return nil, err
	}
	st.SetWriteCompression(false)
	cl.mu.Lock()
	bound := cl.frames[st.ConnDone()]
	cl.mu.Unlock()
	if bound == 0 {
		bound = cl.frame
	}
	x := newConv(st, bound, cl.dec)
	if cl.observer != nil {
		if report, ok := ctx.Value(requestObservationKey{}).(*requestObservation); ok {
			report.stream(st)
			x.observation = report
			if req.GetReadBlob() != nil || req.GetWriteBlob() != nil {
				x.blob = &blobObservation{from: req.GetReadBlob().GetFrom()}
				report.blob = x.blob
			}
			if kind := report.attrs[0].Value.AsString(); kind == "subscribe" || kind == "subscribe_log" || kind == "subscribe_feed" || kind == "open_channel" {
				report.mu.Lock()
				report.stop = context.AfterFunc(ctx, func() { report.finish(ctx.Err()) })
				report.mu.Unlock()
			}
		}
	}
	// The request may wait on flow control; ctx ending resets the stream
	// so the write gives up.
	stop := context.AfterFunc(ctx, func() { st.Reset(keywire.CodeCancel) })
	err = x.sendRequest(ctx, cl.observer, req)
	stop()
	if err != nil {
		st.Reset(codeInvalid)
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, fmt.Errorf("%w: %w", errSending, err)
	}
	return x, nil
}

// errSending marks a request that failed while being sent: some of it,
// or all, may have reached the Node.
var errSending = errors.New("keywire: the state request was cut off while sent")

// first reads the answer's first message: a Failure becomes a *Failure.
func (cl *Client) first(x *conv) (*statepb.Envelope, error) {
	env, err := x.recv(true)
	// A Node of another version answers in its own: its Failure says
	// which versions it speaks (spec/state.md, 5.1).
	if errors.Is(err, errVersion) && env.Version != 0 {
		if f := env.GetFailure(); f != nil && f.GetCode() == "version" && checkAnswer(f.GetCode(), f.GetMessage()) == nil {
			return nil, &Failure{Code: f.GetCode(), Message: f.GetMessage(), Supported: f.GetSupported()}
		}
	}
	if err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		if errors.Is(err, errVersion) || errors.Is(err, statewire.ErrMalformed) || errors.Is(err, statewire.ErrFrame) {
			err = fmt.Errorf("%w: %w", ErrInvalidExchange, err)
		}
		return nil, err
	}
	if f := env.GetFailure(); f != nil {
		if err := checkAnswer(f.GetCode(), f.GetMessage()); err != nil {
			return nil, err
		}
		return nil, &Failure{Code: f.GetCode(), Message: f.GetMessage()}
	}
	return env, nil
}

// checkAnswer checks a code and message a Node answered with, in a
// Failure, a rejection or a read-back, against the bounds its Node keeps
// to (spec/state.md, 5.2): anything else breaks the protocol.
func checkAnswer(code, message string) error {
	if !validCode(code) || !validMessage(message) {
		return fmt.Errorf("%w: a code or message out of bounds", ErrInvalidExchange)
	}
	return nil
}

// ask sends req on a stream of its own and returns the answer.
func (cl *Client) ask(ctx context.Context, req *statepb.Envelope) (*statepb.Envelope, <-chan struct{}, error) {
	x, err := cl.open(ctx, req)
	if err != nil {
		return nil, nil, err
	}
	defer x.st.Reset(keywire.CodeCancel)
	defer context.AfterFunc(ctx, func() { x.st.Reset(keywire.CodeCancel) })()
	env, err := cl.first(x)
	if err != nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	return env, x.st.ConnDone(), err
}

// A custom Opener can rotate through arbitrarily many live connections.
// Never evict a limit while its connection could be selected again.
func (cl *Client) rememberFrame(done <-chan struct{}, bound int) error {
	const maxLinks = 64
	cl.mu.Lock()
	defer cl.mu.Unlock()
	select {
	case <-done:
		return nil
	default:
	}
	for link := range cl.frames {
		select {
		case <-link:
			delete(cl.frames, link)
		default:
		}
	}
	if len(cl.frames) == maxLinks && cl.frames[done] == 0 {
		return ErrFull
	}
	cl.frames[done] = bound
	return nil
}

var errUnexpected = fmt.Errorf("%w: an unexpected answer", ErrInvalidExchange)

func (cl *Client) observedInfo(ctx context.Context) (Info, error) {
	env, done, err := cl.ask(ctx, &statepb.Envelope{Body: &statepb.Envelope_Info{Info: &statepb.InfoRequest{}}})
	if err != nil {
		return Info{}, err
	}
	m := env.GetInfoResult()
	if m == nil || len(m.GetOutcomeEpoch()) != 16 || len(m.GetVersions()) == 0 || m.GetFrameBound() < 65536 {
		return Info{}, errUnexpected
	}
	if m.GetFrameBound() > uint64(cl.frame) {
		return Info{}, fmt.Errorf("%w: the Node's frame bound %d exceeds this client's %d", ErrInvalidExchange, m.GetFrameBound(), cl.frame)
	}
	if err := cl.rememberFrame(done, int(m.GetFrameBound())); err != nil {
		return Info{}, err
	}
	return Info{
		Version: m.GetVersions()[0], FrameBound: int(m.GetFrameBound()), OutcomeEpoch: [16]byte(m.GetOutcomeEpoch()),
		Limits: Limits{
			OutcomeAge: time.Duration(m.GetOutcomeAgeMs()) * time.Millisecond, MaxOutcomes: int(m.GetMaxOutcomes()),
			MaxName: int(m.GetMaxName()), MaxValue: int(m.GetMaxValue()), MaxPayload: int(m.GetMaxPayload()),
			PageEntries: int(m.GetPageEntries()), PageBytes: int(m.GetPageBytes()),
			MaxQueryArgs: int(m.GetMaxQueryArgs()), MaxQueryResult: int(m.GetMaxQueryResult()),
			MaxChannelMessage: int(m.GetMaxChannelMessage()), MaxBlob: m.GetMaxBlob(), ChunkSize: int(m.GetChunkSize()),
		},
	}, nil
}

func (cl *Client) observedCommand(ctx context.Context, id [16]byte, name string, payload []byte) ([]byte, error) {
	x, err := cl.open(ctx, &statepb.Envelope{Body: &statepb.Envelope_Command{Command: &statepb.Command{Id: id[:], Name: name, Payload: payload}}})
	if errors.Is(err, errSending) {
		// The whole command may have arrived before the cut.
		return nil, fmt.Errorf("%w: %w", ErrOutcomeUnknown, err)
	}
	if err != nil {
		return nil, err
	}
	defer x.st.Reset(keywire.CodeCancel)
	defer context.AfterFunc(ctx, func() { x.st.Reset(keywire.CodeCancel) })()
	env, err := cl.first(x)
	var f *Failure
	switch {
	case errors.As(err, &f) && f.Code == "indeterminate":
		// The Node cannot tell whether it committed: unknown, as a lost
		// answer is.
		return nil, fmt.Errorf("%w: %w", ErrOutcomeUnknown, f)
	case errors.As(err, &f):
		return nil, f
	case err != nil:
		return nil, fmt.Errorf("%w: %w", ErrOutcomeUnknown, err)
	}
	switch o := env.GetCommandResult().GetOutcome().(type) {
	case *statepb.CommandResult_Accepted:
		// Past this client's MaxCommandResult the command still ran: its
		// outcome is unknown here, as with any answer breaking the
		// protocol.
		r := o.Accepted.GetResult()
		if len(r) > cl.limits.MaxCommandResult {
			return nil, fmt.Errorf("%w: %w: a command result past MaxCommandResult", ErrOutcomeUnknown, ErrInvalidExchange)
		}
		return r, nil
	case *statepb.CommandResult_Rejected:
		// An answer that breaks the protocol may follow a run: the
		// outcome is unknown, as with TypeScript's Uncertain.
		if err := checkAnswer(o.Rejected.GetCode(), o.Rejected.GetMessage()); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrOutcomeUnknown, err)
		}
		return nil, &Rejection{Code: o.Rejected.GetCode(), Message: o.Rejected.GetMessage()}
	}
	return nil, fmt.Errorf("%w: %w", ErrOutcomeUnknown, errUnexpected)
}

func (cl *Client) observedOutcome(ctx context.Context, id [16]byte) (OutcomeStatus, []byte, error) {
	env, _, err := cl.ask(ctx, &statepb.Envelope{Body: &statepb.Envelope_ReadOutcome{ReadOutcome: &statepb.ReadOutcome{Id: id[:]}}})
	if err != nil {
		return OutcomeStatus{}, nil, err
	}
	m := env.GetOutcomeResult()
	if m == nil || len(m.GetOutcomeEpoch()) != 16 {
		return OutcomeStatus{}, nil, errUnexpected
	}
	st := OutcomeStatus{Epoch: [16]byte(m.GetOutcomeEpoch())}
	var result []byte
	digest := func() error {
		if len(m.GetDigest()) != 32 {
			return errUnexpected
		}
		st.Digest = [32]byte(m.GetDigest())
		return nil
	}
	switch o := m.GetOutcome().(type) {
	case *statepb.OutcomeResult_Accepted:
		st.State, result = OutcomeAccepted, o.Accepted.GetResult()
		if len(result) > cl.limits.MaxCommandResult {
			return OutcomeStatus{}, nil, errUnexpected
		}
		err = digest()
	case *statepb.OutcomeResult_Rejected:
		st.State, st.Code, st.Message = OutcomeRejected, o.Rejected.GetCode(), o.Rejected.GetMessage()
		if err := checkAnswer(st.Code, st.Message); err != nil {
			return OutcomeStatus{}, nil, err
		}
		err = digest()
	case *statepb.OutcomeResult_Pending, *statepb.OutcomeResult_Unknown:
		if len(m.GetDigest()) != 0 {
			return OutcomeStatus{}, nil, errUnexpected
		}
		if _, ok := o.(*statepb.OutcomeResult_Pending); ok {
			st.State = OutcomePending
		}
	default:
		return OutcomeStatus{}, nil, errUnexpected
	}
	if err != nil {
		return OutcomeStatus{}, nil, err
	}
	return st, result, nil
}

func (cl *Client) observedQuery(ctx context.Context, name string, args []byte) ([]byte, error) {
	env, _, err := cl.ask(ctx, &statepb.Envelope{Body: &statepb.Envelope_Query{Query: &statepb.Query{Name: name, Args: args}}})
	if err != nil {
		return nil, err
	}
	r := env.GetQueryResult()
	if r == nil || len(r.GetData()) > cl.limits.MaxQueryResult {
		return nil, errUnexpected
	}
	return r.GetData(), nil
}

func (cl *Client) observedSubscribe(ctx context.Context, collection string, from *Cursor) (result *Subscription, resultErr error) {
	req := &statepb.Subscribe{Collection: collection}
	if from != nil {
		req.Cursor = &statepb.Cursor{Epoch: from.Epoch[:], Seq: from.Seq}
	}
	x, err := cl.open(ctx, &statepb.Envelope{Body: &statepb.Envelope_Subscribe{Subscribe: req}})
	if err != nil {
		return nil, err
	}
	first := true
	next := func(ctx context.Context) (result Batch, resultErr error) {
		if x.observation != nil {
			defer func() {
				var bytes int64
				for _, row := range result.Rows {
					bytes += int64(len(row.Data))
				}
				x.observation.batch(resultErr, int64(len(result.Rows)), 0, bytes)
			}()
		}
		defer context.AfterFunc(ctx, func() { x.st.Reset(keywire.CodeCancel) })()
		var env *statepb.Envelope
		var err error
		if first {
			first = false
			env, err = cl.first(x)
		} else {
			env, err = x.recv(false)
			if f := env.GetFailure(); err == nil && f != nil {
				err = &Failure{Code: f.GetCode(), Message: f.GetMessage()}
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				err = ctx.Err()
			}
			return Batch{}, err
		}
		m := env.GetRows()
		if m == nil || m.GetCursor() == nil || len(m.GetCursor().GetEpoch()) != 16 {
			return Batch{}, errUnexpected
		}
		b := Batch{Reset: m.GetReset_(), Synced: m.GetSynced(), more: m.GetMore(),
			Cursor: Cursor{Epoch: [16]byte(m.GetCursor().GetEpoch()), Seq: m.GetCursor().GetSeq()}}
		for _, r := range m.GetRows() {
			if !validName(r.GetId(), cl.limits.MaxName) || len(r.GetData()) > cl.limits.MaxValue || r.GetDeleted() && len(r.GetData()) > 0 {
				return Batch{}, errUnexpected
			}
			b.Rows = append(b.Rows, Row{ID: r.GetId(), Version: r.GetVersion(), Data: r.GetData(), Deleted: r.GetDeleted()})
		}
		return b, nil
	}
	return &Subscription{next: next, close: func() error {
		err := x.st.Close()
		if x.observation != nil {
			x.observation.finish(err)
		}
		return err
	}}, nil
}

// LogFrom is where a log subscription starts: at Offset in Epoch, or if
// Epoch is nil, at the start, or the last Tail entries if Tail is set. A
// resumption more than Tail entries behind the head starts over at the
// last Tail entries, with a reset.
type LogFrom struct {
	Epoch  *[16]byte
	Offset uint64
	Tail   uint64
}

// LogBatch is consecutive entries of a log from Offset, under Epoch; with
// Reset, what the reader held of the log no longer follows on. Synced,
// on a subscription's batch, says it reaches the log's head as the Node
// read it: the last of a catch-up sent in several. A subscription's
// first batch comes even when it holds no entries.
type LogBatch struct {
	Reset   bool
	Synced  bool
	Epoch   [16]byte
	Offset  uint64
	Entries [][]byte
}

// LogSubscription follows one log.
type LogSubscription struct {
	x     *conv
	cl    *Client
	first bool
}

func (cl *Client) observedSubscribeLog(ctx context.Context, log string, from LogFrom) (result *LogSubscription, resultErr error) {
	req := &statepb.SubscribeLog{Log: log, Offset: from.Offset, Tail: from.Tail}
	if from.Epoch != nil {
		req.Epoch = from.Epoch[:]
	}
	x, err := cl.open(ctx, &statepb.Envelope{Body: &statepb.Envelope_SubscribeLog{SubscribeLog: req}})
	if err != nil {
		return nil, err
	}
	return &LogSubscription{x: x, cl: cl, first: true}, nil
}

// Next returns the next batch of entries.
func (ls *LogSubscription) Next(ctx context.Context) (result LogBatch, resultErr error) {
	if ls.x.observation != nil {
		defer func() {
			var bytes int64
			for _, e := range result.Entries {
				bytes += int64(len(e))
			}
			ls.x.observation.batch(resultErr, 0, int64(len(result.Entries)), bytes)
		}()
	}
	defer context.AfterFunc(ctx, func() { ls.x.st.Reset(keywire.CodeCancel) })()
	var env *statepb.Envelope
	var err error
	if ls.first {
		ls.first = false
		env, err = ls.cl.first(ls.x)
	} else {
		env, err = ls.x.recv(false)
		if f := env.GetFailure(); err == nil && f != nil {
			err = &Failure{Code: f.GetCode(), Message: f.GetMessage()}
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return LogBatch{}, err
	}
	return ls.cl.logBatch(env)
}

// Close ends the subscription.
func (ls *LogSubscription) Close() error {
	err := ls.x.st.Close()
	if ls.x.observation != nil {
		ls.x.observation.finish(err)
	}
	return err
}

func (cl *Client) logBatch(env *statepb.Envelope) (LogBatch, error) {
	m := env.GetLog()
	if m == nil || len(m.GetEpoch()) != 16 {
		return LogBatch{}, errUnexpected
	}
	for _, e := range m.GetEntries() {
		if len(e) > cl.limits.MaxValue {
			return LogBatch{}, errUnexpected
		}
	}
	return LogBatch{Reset: m.GetReset_(), Synced: m.GetSynced(), Epoch: [16]byte(m.GetEpoch()), Offset: m.GetOffset(), Entries: m.GetEntries()}, nil
}

func (cl *Client) observedReadLog(ctx context.Context, log string, epoch [16]byte, before, limit uint64) (LogBatch, error) {
	x, err := cl.open(ctx, &statepb.Envelope{Body: &statepb.Envelope_ReadLog{ReadLog: &statepb.ReadLog{Log: log, Epoch: epoch[:], Before: before, Limit: limit}}})
	if err != nil {
		return LogBatch{}, err
	}
	defer x.st.Reset(keywire.CodeCancel)
	defer context.AfterFunc(ctx, func() { x.st.Reset(keywire.CodeCancel) })()
	var pages [][][]byte
	end, total := before, uint64(0)
	for first := true; total < limit && (first || end > 0); first = false {
		var env *statepb.Envelope
		if first {
			env, err = cl.first(x)
		} else if env, err = x.recv(false); err == nil {
			if f := env.GetFailure(); f != nil {
				err = &Failure{Code: f.GetCode(), Message: f.GetMessage()}
			}
		}
		if errors.Is(err, io.EOF) && !first {
			break
		}
		if err != nil {
			if ctx.Err() != nil {
				err = ctx.Err()
			}
			return LogBatch{}, err
		}
		b, err := cl.logBatch(env)
		if err != nil {
			return LogBatch{}, err
		}
		n := uint64(len(b.Entries))
		if b.Reset || b.Synced || b.Epoch != epoch || b.Offset > end || end-b.Offset != n || n == 0 && !first || total+n > limit {
			return LogBatch{}, fmt.Errorf("%w: a log page out of order", ErrInvalidExchange)
		}
		if n == 0 {
			break
		}
		pages = append(pages, b.Entries)
		end, total = b.Offset, total+n
	}
	entries := make([][]byte, 0, total)
	for i := len(pages) - 1; i >= 0; i-- {
		entries = append(entries, pages[i]...)
	}
	return LogBatch{Epoch: epoch, Offset: end, Entries: entries}, nil
}

func (cl *Client) observedOpenChannel(ctx context.Context, name string, payload []byte) (result Channel, resultErr error) {
	x, err := cl.open(ctx, &statepb.Envelope{Body: &statepb.Envelope_OpenChannel{OpenChannel: &statepb.OpenChannel{Name: name, Payload: payload}}})
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { x.st.Reset(keywire.CodeCancel) })
	env, err := cl.first(x)
	if err == nil && env.GetChannelOpened() == nil {
		err = errUnexpected
	}
	if err != nil {
		stop()
		x.st.Reset(keywire.CodeCancel)
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, err
	}
	if x.observation != nil {
		x.observation.beginStream()
	}
	ch := newChannel(x, true, cl.limits.MaxChannelMessage)
	go ch.read()
	return ch, nil
}
