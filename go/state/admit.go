package state

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statepb"
	"github.com/openvandra/keywire/go/internal/statewire"
	"github.com/openvandra/keywire/go/observe"
)

// errTooLarge answers a request whose payload declares more than its
// registration's cap.
var errTooLarge = &failure{code: "too_large", msg: "the payload is too large for this request"}

// errDeadline is the cause a route's deadline (WithDeadline) ends a
// request's contexts with.
var errDeadline = errors.New("keywire: state request past its route's deadline")

// errTimedOut answers a request its route's deadline ended with nothing
// sent and, for a command, nothing under its key able to commit;
// errTimedOutSent resets the stream of one it ended otherwise: a frame
// half written, or a command whose outcome is unknown (one that
// committed, or that waited for another under its key), whose answer is
// then withheld as a lost one is.
var (
	errTimedOut     = &failure{code: "timeout", msg: "the request took too long"}
	errTimedOutSent = &failure{code: "timeout", msg: "the request took too long", reset: true}
)

// withDue is ctx ending at due too, with errDeadline as its cause, or ctx
// if due is zero.
func withDue(ctx context.Context, due time.Time) (context.Context, context.CancelFunc) {
	if due.IsZero() {
		return ctx, func() {}
	}
	return context.WithDeadlineCause(ctx, due, errDeadline)
}

// pastDue reports whether a route's deadline ended ctx (withDue), before
// anything else did.
func pastDue(ctx context.Context) bool { return errors.Is(context.Cause(ctx), errDeadline) }

// overdue is what a request ends with whose answer's sending by its
// deadline (sendBy, under ctx from withDue) failed with err: a write the
// deadline cut resets the stream; a wait for the guard it ended, nothing
// sent, is answered with told, or resets if told is nil; err otherwise.
func overdue(ctx context.Context, err error, told *failure) error {
	var f *failure
	switch {
	case err == nil || errors.As(err, &f):
		return err
	case errors.Is(err, os.ErrDeadlineExceeded):
		return errTimedOutSent
	case pastDue(ctx) && told != nil:
		return told
	case pastDue(ctx):
		return errTimedOutSent
	}
	return err
}

// late is what a request's own failure f becomes once its deadline
// passed before f was sent: timeout, but for a command only when f is
// known to have committed nothing under its key (uncommitted). Any other
// command's outcome is unknown, a replay's of a committed one included:
// its stream is reset.
func late(f *failure, command bool) *failure {
	if command && !f.uncommitted {
		return errTimedOutSent
	}
	return errTimedOut
}

// admitted admits a command, query or channel open read up to its payload
// (h), which passed Access and Authorize, to route under a: its declared
// length within the cap, then Admit; only then it reads the payload, and
// returns the whole message with the release the caller defers until its
// handler returned, and the request's deadline, admission plus the
// route's WithDeadline, zero without one. A request it refuses, or whose
// payload fails to arrive within the route's read timeout or deadline or
// to decode, it releases itself; none of a refused request's payload is
// read. ctx is the request's guard's: a refusal, or the peer going away,
// interrupts the payload's read, and the request ends with errCancelled,
// released, which serve answers forbidden if refused.
func (s *State) admitted(ctx context.Context, x *conv, h *statewire.Head, a admission, peer keywire.Peer, route string) (*statepb.Envelope, func(), time.Time, error) {
	if h.Payload > a.maxPayload {
		return nil, nil, time.Time{}, errTooLarge
	}
	release := func() {}
	if a.admit != nil {
		rel, err := s.callAdmit(ctx, a, peer, route, h.Payload)
		if rel != nil {
			release = sync.OnceFunc(rel)
		}
		if err != nil {
			release()
			return nil, nil, time.Time{}, admitFailure(err)
		}
	}
	// The payload is bounded in time by the route's read timeout, from
	// here, and by its deadline, from here too, whichever ends first; its
	// read ends at once when ctx does. One the read timeout cuts ends as
	// one cut short; one the deadline cuts, timeout.
	admittedAt := time.Now()
	by := admittedAt.Add(a.readTimeout)
	var due time.Time
	if a.deadline > 0 {
		due = admittedAt.Add(a.deadline)
		if due.Before(by) {
			by = due
		}
	}
	_ = x.st.SetReadDeadline(by)
	interrupt := context.AfterFunc(ctx, func() { _ = x.st.SetReadDeadline(time.Now()) })
	var env *statepb.Envelope
	var err error
	if ctx.Err() == nil {
		if s.opts.Observer != nil {
			pctx, end := startObservation(s.opts.Observer, ctx, observe.Op{Name: "state.payload"})
			env, err = h.Rest()
			reported := err
			if ctx.Err() != nil {
				reported = ctx.Err()
				if errors.Is(context.Cause(ctx), errRefusedCheck) {
					reported = ErrForbidden
				}
			}
			end(observationEnd(pctx, reported))
		} else {
			env, err = h.Rest()
		}
	}
	interrupt()
	if ctx.Err() != nil {
		// Refused or gone, whether or not the read ended first: nothing
		// runs, and a deadline the interruption set is left to a stream
		// that ends.
		release()
		return nil, nil, time.Time{}, errCancelled
	}
	_ = x.st.SetReadDeadline(time.Time{})
	if err != nil {
		release()
		if by.Equal(due) && errors.Is(err, os.ErrDeadlineExceeded) {
			// A command is answered timeout only when nothing under its
			// key can commit, which a request that took no key cannot
			// tell: its stream is reset, its outcome unknown.
			if h.Body == statewire.BodyCommand {
				return nil, nil, time.Time{}, errTimedOutSent
			}
			return nil, nil, time.Time{}, errTimedOut
		}
		return nil, nil, time.Time{}, errInvalid
	}
	if x.read != nil {
		x.read()
	}
	x.due = due
	return env, release, due, nil
}

// admitFailure is what an Admit's refusal tells the peer: a *Rejection's
// code and message, anything else internal; observers learn err.
func admitFailure(err error) error {
	var rej *Rejection
	if errors.As(err, &rej) && validCode(rej.Code) && validMessage(rej.Message) {
		return &failure{code: rej.Code, msg: rej.Message, reason: err}
	}
	return &failure{code: "internal", msg: "the request failed", reason: err}
}
