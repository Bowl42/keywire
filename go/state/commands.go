package state

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"time"
	"unicode/utf8"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/observe"
)

// CommandHandler executes a command inside call.Tx. Returning a
// *Rejection discards its writes and records the rejection; any other
// error discards them without recording an outcome, so a resend runs the
// command again. Only Tx writes commit with the outcome: any other effect
// must be idempotent by the command's key (Peer.Key and ID). It must not
// call State.Update.
type CommandHandler func(ctx context.Context, call Call) error

// Call is one command as its handler sees it.
type Call struct {
	// Peer.Key and ID form the command's key.
	Peer    keywire.Peer
	ID      [16]byte
	Name    string
	Payload []byte
	Tx      Tx
	result  *callResult
}

// callResult is what a handler set, until it returned.
type callResult struct {
	mu   sync.Mutex
	most int
	// kept: the store keeps results.
	kept bool
	data []byte
	// err fails the command: a result past most, or one the store cannot
	// keep, was set. sealed: the handler returned.
	err    error
	sealed bool
}

var (
	errResultTooLarge = errors.New("keywire: a command result past MaxCommandResult")
	errResultSealed   = errors.New("keywire: a command result set after its handler returned")
	errResultNotKept  = errors.New("keywire: a command result set, but the State's Store cannot keep results (ResultStore)")
)

// SetResult sets what the command answers its sender with, if it is
// accepted, copying b; a later call replaces it. The result commits with
// the outcome, so a resend of the command gets it again, as does its
// read-back; a rejection carries none. Past MaxCommandResult, or with a
// Store that cannot keep results (ResultStore), it returns an error and the
// command fails (internal), whatever the handler returns or sets
// afterwards, its writes discarded; setting an empty result does neither.
// Once the handler returned it does nothing and returns an error.
func (c Call) SetResult(b []byte) error { return c.result.set(b) }

func (r *callResult) set(b []byte) error {
	if r == nil {
		return errors.New("keywire: SetResult outside a command handler")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.sealed:
		return errResultSealed
	case r.err != nil:
		return r.err
	case len(b) > r.most:
		r.err, r.data = errResultTooLarge, nil
		return r.err
	case len(b) > 0 && !r.kept:
		r.err = errResultNotKept
		return r.err
	}
	r.data = append([]byte(nil), b...)
	return nil
}

// seal ends SetResult and returns the result set, or the error that
// fails the command.
func (r *callResult) seal() ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sealed = true
	if r.err != nil {
		return nil, r.err
	}
	return r.data, nil
}

// UnlockedHandler executes a command registered with HandleUnlocked,
// outside the State's write transaction, so work that takes long (network
// calls, starting processes, waiting on another lock) blocks no other
// write. It has no Tx: it may call State.Update as it goes, each call a
// transaction of its own that commits on its own.
//
// Its outcome is recorded in one short transaction once it returned, as a
// CommandHandler's is: nil records accepted, with the result it set
// (UnlockedCall.SetResult); a *Rejection records the rejection; any other
// error records nothing, so a resend runs the command again. Unlike a
// CommandHandler's, its writes are not undone by a rejection or an error:
// what its State.Update calls committed stays committed whatever it
// returns. It may run more than once for one key (a crash, an error, a
// failed record, or its ctx ending first), so every effect, its
// State.Update calls included, must be idempotent by the command's key
// (Peer.Key and ID).
//
// The key holds as for a CommandHandler: while it runs, a resend under
// the same key with the same name and payload waits for it and gets its
// outcome, never running it a second time; a resend once its outcome is
// recorded gets that outcome, the handler not run. If it ends without an
// outcome, a waiting resend runs it.
//
// ctx ends when the requesting connection ends, the State closes or the
// registration's WithDeadline passes: the handler should then stop and
// return ctx's error, which records nothing. Once it returned nil its
// outcome is recorded even if the sender has gone meanwhile.
type UnlockedHandler func(ctx context.Context, call UnlockedCall) error

// UnlockedCall is one command as its UnlockedHandler sees it.
type UnlockedCall struct {
	// Peer.Key and ID form the command's key.
	Peer    keywire.Peer
	ID      [16]byte
	Name    string
	Payload []byte
	result  *callResult
}

// SetResult sets what the command answers its sender with, if it is
// accepted, as Call.SetResult does: the result is recorded with the
// outcome once the handler returned.
func (c UnlockedCall) SetResult(b []byte) error { return c.result.set(b) }

// commands is the State's command bookkeeping (spec/state.md, 2.4).
type commands struct {
	mu       sync.Mutex
	inflight map[CommandKey]*flight
	// unlocked counts the flights of unlocked commands (HandleUnlocked)
	// in inflight: Commanding bounds the others, UnlockedCommanding these.
	unlocked int
	// stored are the outcomes committed; reserved those of commands
	// between their reservation and their end. storedBytes and
	// reservedBytes are the bytes of their results, reserved once a
	// handler returned one; counted only if the store keeps results
	// (results).
	stored, reserved           int
	storedBytes, reservedBytes int
	results                    bool
	epoch                      [16]byte
	// The outcome clock: base at Open, advancing by the monotonic clock.
	base    uint64
	opened  time.Time
	elapsed func() time.Duration
	ageMs   uint64
}

type flight struct {
	// name is the command's, for authorizing a read-back while it runs.
	name   string
	digest [32]byte
	done   chan struct{}
	out    commandAnswer
	err    error
}

// commandAnswer is a command's outcome as the State answers it: the outcome and
// the result recorded with it, if any.
type commandAnswer struct {
	Outcome
	result []byte
}

// commandDigest identifies a command's name and payload.
func commandDigest(name string, payload []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("keywire state command\x00"))
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], uint16(len(name)))
	h.Write(n[:])
	h.Write([]byte(name))
	h.Write(payload)
	return [32]byte(h.Sum(nil))
}

// open reads the outcome metadata, drawing a new outcome_epoch and
// dropping every outcome if it is absent, of another store epoch, or of a
// longer OutcomeAge than the one now configured.
func (c *commands) open(ctx context.Context, s *State) error {
	c.inflight = map[CommandKey]*flight{}
	c.ageMs = uint64(s.limits.OutcomeAge.Milliseconds())
	c.opened = time.Now()
	c.elapsed = func() time.Duration { return time.Since(c.opened) }
	return s.store.Update(ctx, func(tx StoreTx) error {
		m, ok, err := tx.OutcomeMeta()
		if err != nil {
			return err
		}
		if ok {
			c.base = m.Clock
		}
		if ok && m.StoreEpoch == s.epoch && m.AgeMs <= c.ageMs {
			c.epoch = m.Epoch
		} else {
			if err := tx.DropAllOutcomes(); err != nil {
				return err
			}
			c.epoch = randomEpoch()
		}
		if c.stored, err = tx.Outcomes(); err != nil {
			return err
		}
		// Results are kept by a store whose Store and StoreTx both can.
		rtx, ok := tx.(ResultStoreTx)
		if _, store := s.store.(ResultStore); ok && store {
			c.results = true
			if c.storedBytes, err = rtx.OutcomeResultBytes(); err != nil {
				return err
			}
		}
		return tx.SetOutcomeMeta(OutcomeMeta{Epoch: c.epoch, StoreEpoch: s.epoch, Clock: c.base, AgeMs: c.ageMs})
	})
}

// clock is the outcome clock now, in ms.
func (c *commands) clock() uint64 { return c.base + uint64(c.elapsed().Milliseconds()) }

func (c *commands) meta(s *State) OutcomeMeta {
	return OutcomeMeta{Epoch: c.epoch, StoreEpoch: s.epoch, Clock: c.clock(), AgeMs: c.ageMs}
}

var (
	errRecorded = &controlOutcome{"recorded", observe.ClassOK}
	errNoRoom   = &controlOutcome{"no room", observe.ClassBusy}
)

// command runs one command once per key and returns its outcome, or the
// failure to tell the client.
func (s *State) command(ctx context.Context, peer keywire.Peer, role Access, id [16]byte, name string, payload []byte) (commandAnswer, error) {
	return s.runCommand(ctx, peer, role, id, name, payload, func(Access) error {
		if err := s.auth.ask(ctx, AuthRequest{Peer: peer, Kind: KindCommand, Name: name}); err != nil {
			return forbidden(err)
		}
		return nil
	})
}

// runCommand is command, authorize its check, asked with the command's
// Access: a served command's is its request's first (guardRequest).
func (s *State) runCommand(ctx context.Context, peer keywire.Peer, role Access, id [16]byte, name string, payload []byte, authorize func(Access) error) (commandAnswer, error) {
	reg, out, err := s.commandFor(role, name, authorize)
	if reg == nil || err != nil {
		return out, err
	}
	return s.runRegistered(ctx, peer, reg, id, name, payload, time.Time{})
}

// commandFor is the registration of command name, once a peer of role
// may make it: Access, then authorize, asked with the command's Access.
// An unknown name is answered with its rejection, and no registration.
func (s *State) commandFor(role Access, name string, authorize func(Access) error) (*commandReg, commandAnswer, error) {
	reg := s.reg.commands[name]
	if reg == nil {
		if role == Guests {
			return nil, commandAnswer{}, errForbidden
		}
		return nil, commandAnswer{Outcome: Outcome{Rejected: true, Code: "unknown_command", Message: "no command named " + name}}, nil
	}
	if reg.access&role == 0 {
		return nil, commandAnswer{}, errForbidden
	}
	// A replay is asked again: its recorded answer is the peer's only if
	// it may make the command now.
	if err := authorize(reg.access); err != nil {
		return nil, commandAnswer{}, err
	}
	return reg, commandAnswer{}, nil
}

// runRegistered runs command name of reg, which its peer may make, once
// per key, and returns its outcome. due, if set, is the request's
// deadline (WithDeadline): it ends the wait for the key and the handler's
// ctx. A command it ends while it holds the key, before its handler
// started or once its handler returned an error, commits nothing, and
// none other under the key runs meanwhile: it fails errTimedOut. One it
// ends waiting for another under the key, which may still commit, fails
// errTimedOutSent, its outcome unknown. The commit of a handler that
// returned nil goes on under ctx.
func (s *State) runRegistered(ctx context.Context, peer keywire.Peer, reg *commandReg, id [16]byte, name string, payload []byte, due time.Time) (commandAnswer, error) {
	key := CommandKey{Peer: peer.Key, ID: id}
	digest := commandDigest(name, payload)
	hctx, cancel := withDue(ctx, due)
	defer cancel()
	c := &s.cmd
	c.mu.Lock()
	for f := c.inflight[key]; f != nil; f = c.inflight[key] {
		c.mu.Unlock()
		if f.digest != digest {
			return commandAnswer{}, errConflict
		}
		var keyEnd observe.EndFunc
		if s.opts.Observer != nil {
			_, keyEnd = startObservation(s.opts.Observer, hctx, observe.Op{Name: "state.key"})
		}
		select {
		case <-f.done:
			if keyEnd != nil {
				keyEnd(observe.End{Class: observe.ClassOK})
			}
		case <-hctx.Done():
			if keyEnd != nil {
				keyEnd(observationEnd(hctx, hctx.Err()))
			}
			// The command in flight may still commit: this one's outcome
			// is unknown, never timeout, which tells the client nothing
			// committed.
			if pastDue(hctx) {
				return commandAnswer{}, errTimedOutSent
			}
			return commandAnswer{}, ctx.Err()
		}
		// An outcome is this command's too. A flight that ended without
		// one (its requester gone, a failed commit) recorded nothing: this
		// request runs the command itself.
		if f.err == nil {
			return f.out, nil
		}
		c.mu.Lock()
	}
	unlocked := reg.unlocked != nil
	limit, full := "commanding", len(c.inflight)-c.unlocked >= s.limits.Commanding
	if unlocked {
		limit, full = "unlocked_commanding", c.unlocked >= s.limits.UnlockedCommanding
	}
	if full {
		c.mu.Unlock()
		if s.opts.Observer != nil {
			s.busy(ctx, limit, "command")
		}
		return commandAnswer{}, errBusy
	}
	f := &flight{name: name, digest: digest, done: make(chan struct{})}
	c.inflight[key] = f
	if unlocked {
		c.unlocked++
	}
	c.mu.Unlock()
	if unlocked {
		f.out, f.err = s.executeUnlocked(ctx, hctx, key, reg.unlocked, digest, UnlockedCall{Peer: peer, ID: id, Name: name, Payload: payload})
	} else {
		f.out, f.err = s.execute(ctx, hctx, key, reg.h, digest, Call{Peer: peer, ID: id, Name: name, Payload: payload})
	}
	c.mu.Lock()
	delete(c.inflight, key)
	if unlocked {
		c.unlocked--
	}
	c.mu.Unlock()
	close(f.done)
	return f.out, f.err
}

// execute runs the handler in transaction A with the outcome, within a
// reservation; a rejection records in transaction B. The transactions run
// under ctx, the handler under hctx, which a deadline may end sooner: a
// handler past it never starts, and one returning an error other than a
// *Rejection once it passed fails errTimedOut.
func (s *State) execute(ctx, hctx context.Context, key CommandKey, h CommandHandler, digest [32]byte, call Call) (commandAnswer, error) {
	c := &s.cmd
	reserved := false
	// size is the bytes of the result reserved, within reserved.
	size := 0
	release := func(stored bool) {
		c.mu.Lock()
		if reserved {
			c.reserved--
			c.reservedBytes -= size
			if stored {
				c.stored++
				c.storedBytes += size
			}
		}
		c.mu.Unlock()
	}
	var out commandAnswer
	var err error
	// failed: the handler returned an error, under the key this command
	// holds, so nothing of it committed.
	failed := false
	for expired := false; ; expired = true {
		var recorded commandAnswer
		err = s.updatePurpose(ctx, "command", func(t *stateTx) error {
			var ok bool
			var err error
			if c.results {
				recorded.Outcome, recorded.result, ok, err = t.st.(ResultStoreTx).OutcomeResult(key)
			} else {
				recorded.Outcome, ok, err = t.st.Outcome(key)
			}
			if err != nil {
				return err
			}
			if ok {
				return errRecorded
			}
			if pastDue(hctx) {
				return errTimedOut
			}
			if !reserved {
				c.mu.Lock()
				if c.stored+c.reserved >= s.limits.MaxOutcomes {
					c.mu.Unlock()
					return errNoRoom
				}
				c.reserved++
				reserved = true
				c.mu.Unlock()
			}
			call.Tx = t
			call.result = &callResult{most: s.limits.MaxCommandResult, kept: c.results}
			herr := runHandler(s, t.ctx, hctx, h, call)
			// Nothing the handler kept may write once it returned.
			t.sealNative()
			result, rerr := call.result.seal()
			if herr != nil {
				var rej *Rejection
				if pastDue(hctx) && !errors.As(herr, &rej) {
					return errTimedOut
				}
				failed = true
				return herr
			}
			if rerr != nil {
				failed = true
				return rerr
			}
			// The result's bytes are reserved as the count was; past
			// MaxOutcomeBytes, the handler's writes are discarded and the
			// command waits on expiry as for a count. No result needs no
			// room, even past a MaxOutcomeBytes lowered since.
			c.mu.Lock()
			if len(result) > 0 && c.storedBytes+c.reservedBytes+len(result) > s.limits.MaxOutcomeBytes {
				c.mu.Unlock()
				return errNoRoom
			}
			c.reservedBytes += len(result)
			size = len(result)
			c.mu.Unlock()
			out = commandAnswer{Outcome{Name: call.Name, Digest: digest, At: c.clock()}, result}
			// A result set needs a store that keeps it (SetResult).
			if c.results {
				err = t.st.(ResultStoreTx).PutOutcomeResult(key, out.Outcome, result)
			} else {
				err = t.st.PutOutcome(key, out.Outcome)
			}
			if err != nil {
				return err
			}
			return t.st.SetOutcomeMeta(c.meta(s))
		})
		switch {
		case errors.Is(err, ErrIndeterminate):
			release(false)
			return commandAnswer{}, errIndeterminate
		case errors.Is(err, errRecorded):
			if recorded.Digest != digest {
				return commandAnswer{}, errConflict
			}
			return recorded, nil
		case errors.Is(err, errNoRoom) && !expired:
			if err := s.expire(ctx); err != nil {
				return commandAnswer{}, failInternal(err)
			}
			continue
		case errors.Is(err, errNoRoom):
			if s.opts.Observer != nil {
				s.busy(ctx, "outcomes", "command")
			}
			return commandAnswer{}, errBusy
		case err == nil:
			release(true)
			return out, nil
		}
		break
	}
	var rej *Rejection
	if errors.As(err, &rej) && validCode(rej.Code) && validMessage(rej.Message) {
		failed = false
		out = commandAnswer{Outcome: Outcome{Name: call.Name, Digest: digest, Rejected: true, Code: rej.Code, Message: rej.Message}}
		err = s.updatePurpose(ctx, "rejection", func(t *stateTx) error {
			out.At = c.clock()
			if err := t.st.PutOutcome(key, out.Outcome); err != nil {
				return err
			}
			return t.st.SetOutcomeMeta(c.meta(s))
		})
		if err == nil {
			release(true)
			return out, nil
		}
	}
	release(false)
	if errors.Is(err, ErrIndeterminate) {
		return commandAnswer{}, errIndeterminate
	}
	f := failInternal(err).(*failure)
	if failed {
		f = &failure{code: f.code, msg: f.msg, reason: f.reason, uncommitted: true}
	}
	return commandAnswer{}, f
}

// executeUnlocked runs an unlocked command's handler outside any
// transaction, within a reservation, and records its outcome in a short
// transaction of its own once it returned. The caller holds the key, so
// nothing else records under it meanwhile.
func (s *State) executeUnlocked(ctx, hctx context.Context, key CommandKey, h UnlockedHandler, digest [32]byte, call UnlockedCall) (commandAnswer, error) {
	c := &s.cmd
	if err := s.stopped(); err != nil {
		return commandAnswer{}, failInternal(err)
	}
	// Recorded already: its answer, read as a read-back reads it.
	var recorded commandAnswer
	var ok bool
	var err error
	if rs, kept := s.store.(ResultStore); kept && c.results {
		recorded.Outcome, recorded.result, ok, err = rs.OutcomeResult(ctx, key)
	} else {
		recorded.Outcome, ok, err = s.store.Outcome(ctx, key)
	}
	switch {
	case err != nil:
		return commandAnswer{}, failInternal(err)
	case ok && recorded.Digest != digest:
		return commandAnswer{}, errConflict
	case ok:
		return recorded, nil
	case pastDue(hctx):
		return commandAnswer{}, errTimedOut
	}
	// room reserves an outcome's count, or its result's bytes, dropping
	// expired outcomes once if there is none.
	room := func(fits func() bool, take func()) error {
		for expired := false; ; expired = true {
			c.mu.Lock()
			if fits() {
				take()
				c.mu.Unlock()
				return nil
			}
			c.mu.Unlock()
			if expired {
				if s.opts.Observer != nil {
					s.busy(ctx, "outcomes", "command")
				}
				return errBusy
			}
			if err := s.expire(ctx); err != nil {
				return failInternal(err)
			}
		}
	}
	if err := room(func() bool { return c.stored+c.reserved < s.limits.MaxOutcomes }, func() { c.reserved++ }); err != nil {
		return commandAnswer{}, err
	}
	size := 0
	release := func(stored bool) {
		c.mu.Lock()
		c.reserved--
		c.reservedBytes -= size
		if stored {
			c.stored++
			c.storedBytes += size
		}
		c.mu.Unlock()
	}
	call.result = &callResult{most: s.limits.MaxCommandResult, kept: c.results}
	herr := runHandler(s, ctx, hctx, h, call)
	result, rerr := call.result.seal()
	var out commandAnswer
	var rej *Rejection
	switch {
	case errors.As(herr, &rej) && validCode(rej.Code) && validMessage(rej.Message):
		out = commandAnswer{Outcome: Outcome{Name: call.Name, Digest: digest, Rejected: true, Code: rej.Code, Message: rej.Message}}
	case herr != nil && pastDue(hctx) && rej == nil:
		release(false)
		return commandAnswer{}, errTimedOut
	case herr == nil && rerr != nil:
		herr = rerr
		fallthrough
	case herr != nil:
		release(false)
		// Nothing is recorded under the key: a resend runs it again.
		f := failInternal(herr).(*failure)
		return commandAnswer{}, &failure{code: f.code, msg: f.msg, reason: f.reason, uncommitted: true}
	default:
		// No result needs no room, even past a MaxOutcomeBytes lowered
		// since. Past it, the handler's effects stay and nothing is
		// recorded: busy, and a resend runs it again.
		if len(result) > 0 {
			if err := room(func() bool { return c.storedBytes+c.reservedBytes+len(result) <= s.limits.MaxOutcomeBytes }, func() {
				c.reservedBytes += len(result)
				size = len(result)
			}); err != nil {
				release(false)
				return commandAnswer{}, err
			}
		}
		out = commandAnswer{Outcome{Name: call.Name, Digest: digest}, result}
	}
	// The outcome is recorded whether or not the sender is still there.
	err = s.updatePurpose(context.WithoutCancel(ctx), "command", func(t *stateTx) error {
		out.At = c.clock()
		var err error
		if c.results && !out.Rejected {
			err = t.st.(ResultStoreTx).PutOutcomeResult(key, out.Outcome, out.result)
		} else {
			err = t.st.PutOutcome(key, out.Outcome)
		}
		if err != nil {
			return err
		}
		return t.st.SetOutcomeMeta(c.meta(s))
	})
	if err != nil {
		release(false)
		if errors.Is(err, ErrIndeterminate) {
			return commandAnswer{}, errIndeterminate
		}
		return commandAnswer{}, failInternal(err)
	}
	release(true)
	return out, nil
}

// OutcomeState is what a read-back finds of a command (spec/state.md, 2.4).
type OutcomeState uint8

const (
	// OutcomeUnknown: nothing is recorded or in flight under the key now.
	// It is not proof the command never runs.
	OutcomeUnknown OutcomeState = iota
	// OutcomePending: the command is in flight.
	OutcomePending
	OutcomeAccepted
	OutcomeRejected
)

var outcomeStateNames = [...]string{"unknown", "pending", "accepted", "rejected"}

func (o OutcomeState) String() string {
	if int(o) < len(outcomeStateNames) {
		return outcomeStateNames[o]
	}
	return "invalid"
}

// OutcomeStatus is a read-back's answer.
type OutcomeStatus struct {
	// Epoch is the Node's outcome_epoch now.
	Epoch [16]byte
	State OutcomeState
	// Digest is the recorded command's, with Accepted and Rejected.
	Digest [32]byte
	// Code and Message are the rejection's, with Rejected.
	Code    string
	Message string
}

// readOutcome looks up the outcome of key for a peer of role: a
// reservation held now first, then the store's committed snapshot. It
// never takes the update lock nor waits for a handler; it authorizes what
// it found, with the command's name and Access (or none and every
// command's, when it found nothing), and tells a refused peer nothing of
// it (spec/state.md, 2.4).
func (s *State) readOutcome(ctx context.Context, role Access, key CommandKey, authorize func(name string, access Access) error) (OutcomeStatus, []byte, error) {
	c := &s.cmd
	st := OutcomeStatus{Epoch: c.epoch}
	var name string
	found := false
	c.mu.Lock()
	if f := c.inflight[key]; f != nil {
		name, found = f.name, true
		st.State = OutcomePending
	}
	c.mu.Unlock()
	var result []byte
	if !found {
		var o Outcome
		var ok bool
		var err error
		if rs, kept := s.store.(ResultStore); kept && c.results {
			o, result, ok, err = rs.OutcomeResult(ctx, key)
		} else {
			o, ok, err = s.store.Outcome(ctx, key)
		}
		if err != nil {
			return OutcomeStatus{}, nil, failInternal(err)
		}
		if ok {
			name, found = o.Name, true
			st.State, st.Digest = OutcomeAccepted, o.Digest
			if o.Rejected {
				st.State, st.Code, st.Message, result = OutcomeRejected, o.Code, o.Message, nil
			}
		}
	}
	if found {
		reg := s.reg.commands[name]
		if reg == nil || reg.access&role == 0 {
			return OutcomeStatus{}, nil, forbidden(errors.New("no command " + name + " admits the peer"))
		}
		if err := authorize(name, reg.access); err != nil {
			return OutcomeStatus{}, nil, err
		}
		return st, result, nil
	}
	var any Access
	for _, reg := range s.reg.commands {
		any |= reg.access
	}
	if any&role == 0 {
		return OutcomeStatus{}, nil, forbidden(errors.New("no command admits the peer"))
	}
	if err := authorize("", any); err != nil {
		return OutcomeStatus{}, nil, err
	}
	return st, nil, nil
}

// expire drops at most 64 expired outcomes, in a transaction of its own.
func (s *State) expire(ctx context.Context) (result error) {
	c := &s.cmd
	dropped, size := 0, 0
	if s.opts.Observer != nil {
		var end observe.EndFunc
		ctx, end = startObservation(s.opts.Observer, ctx, observe.Op{Name: "state.outcomes.drop"})
		defer func() {
			e := observationEnd(ctx, result)
			e.Attrs = append(e.Attrs, observe.I("dropped", int64(dropped)))
			end(e)
		}()
	}
	err := s.updateTx(ctx, func(t *stateTx) error {
		var before uint64
		if now := c.clock(); now > c.ageMs {
			before = now - c.ageMs
		}
		var err error
		if c.results {
			dropped, size, err = t.st.(ResultStoreTx).DropOutcomeResults(before, 64)
		} else {
			dropped, err = t.st.DropOutcomes(before, 64)
		}
		if err != nil {
			return err
		}
		return t.st.SetOutcomeMeta(c.meta(s))
	})
	if err == nil {
		c.mu.Lock()
		c.stored -= dropped
		c.storedBytes -= size
		c.mu.Unlock()
	}
	return err
}

// validCode reports whether code is 1 to 64 bytes of [a-z0-9_].
func validCode(code string) bool {
	if code == "" || len(code) > 64 {
		return false
	}
	for i := range len(code) {
		if b := code[i]; (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '_' {
			return false
		}
	}
	return true
}

func validMessage(m string) bool { return len(m) <= 256 && utf8.ValidString(m) }
