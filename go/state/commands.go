package state

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"time"
	"unicode/utf8"

	keywire "github.com/Bowl42/keywire/go"
	"github.com/Bowl42/keywire/go/observe"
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
}

// commands is the State's command bookkeeping (spec/state.md, 2.4).
type commands struct {
	mu       sync.Mutex
	inflight map[CommandKey]*flight
	// stored are the outcomes committed; reserved those of commands
	// between their reservation and their end.
	stored, reserved int
	epoch            [16]byte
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
	out    Outcome
	err    error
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
func (s *State) command(ctx context.Context, peer keywire.Peer, role Access, id [16]byte, name string, payload []byte) (Outcome, error) {
	return s.runCommand(ctx, peer, role, id, name, payload, func(Access) error {
		if err := s.auth.ask(ctx, AuthRequest{Peer: peer, Kind: KindCommand, Name: name}); err != nil {
			return forbidden(err)
		}
		return nil
	})
}

// runCommand is command, authorize its check, asked with the command's
// Access: a served command's is its request's first (guardRequest).
func (s *State) runCommand(ctx context.Context, peer keywire.Peer, role Access, id [16]byte, name string, payload []byte, authorize func(Access) error) (Outcome, error) {
	reg, out, err := s.commandFor(role, name, authorize)
	if reg == nil || err != nil {
		return out, err
	}
	return s.runRegistered(ctx, peer, reg, id, name, payload, time.Time{})
}

// commandFor is the registration of command name, once a peer of role
// may make it: Access, then authorize, asked with the command's Access.
// An unknown name is answered with its rejection, and no registration.
func (s *State) commandFor(role Access, name string, authorize func(Access) error) (*commandReg, Outcome, error) {
	reg := s.reg.commands[name]
	if reg == nil {
		if role == Guests {
			return nil, Outcome{}, errForbidden
		}
		return nil, Outcome{Rejected: true, Code: "unknown_command", Message: "no command named " + name}, nil
	}
	if reg.access&role == 0 {
		return nil, Outcome{}, errForbidden
	}
	// A replay is asked again: its recorded answer is the peer's only if
	// it may make the command now.
	if err := authorize(reg.access); err != nil {
		return nil, Outcome{}, err
	}
	return reg, Outcome{}, nil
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
func (s *State) runRegistered(ctx context.Context, peer keywire.Peer, reg *commandReg, id [16]byte, name string, payload []byte, due time.Time) (Outcome, error) {
	key := CommandKey{Peer: peer.Key, ID: id}
	digest := commandDigest(name, payload)
	hctx, cancel := withDue(ctx, due)
	defer cancel()
	c := &s.cmd
	c.mu.Lock()
	for f := c.inflight[key]; f != nil; f = c.inflight[key] {
		c.mu.Unlock()
		if f.digest != digest {
			return Outcome{}, errConflict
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
				return Outcome{}, errTimedOutSent
			}
			return Outcome{}, ctx.Err()
		}
		// An outcome is this command's too. A flight that ended without
		// one (its requester gone, a failed commit) recorded nothing: this
		// request runs the command itself.
		if f.err == nil {
			return f.out, nil
		}
		c.mu.Lock()
	}
	if len(c.inflight) >= s.limits.Commanding {
		c.mu.Unlock()
		if s.opts.Observer != nil {
			s.busy(ctx, "commanding", "command")
		}
		return Outcome{}, errBusy
	}
	f := &flight{name: name, digest: digest, done: make(chan struct{})}
	c.inflight[key] = f
	c.mu.Unlock()
	f.out, f.err = s.execute(ctx, hctx, key, reg.h, digest, Call{Peer: peer, ID: id, Name: name, Payload: payload})
	c.mu.Lock()
	delete(c.inflight, key)
	c.mu.Unlock()
	close(f.done)
	return f.out, f.err
}

// execute runs the handler in transaction A with the outcome, within a
// reservation; a rejection records in transaction B. The transactions run
// under ctx, the handler under hctx, which a deadline may end sooner: a
// handler past it never starts, and one returning an error other than a
// *Rejection once it passed fails errTimedOut.
func (s *State) execute(ctx, hctx context.Context, key CommandKey, h CommandHandler, digest [32]byte, call Call) (Outcome, error) {
	c := &s.cmd
	reserved := false
	release := func(stored bool) {
		c.mu.Lock()
		if reserved {
			c.reserved--
			if stored {
				c.stored++
			}
		}
		c.mu.Unlock()
	}
	var out Outcome
	var err error
	// failed: the handler returned an error, under the key this command
	// holds, so nothing of it committed.
	failed := false
	for expired := false; ; expired = true {
		var recorded Outcome
		err = s.updatePurpose(ctx, "command", func(t *stateTx) error {
			o, ok, err := t.st.Outcome(key)
			if err != nil {
				return err
			}
			if ok {
				recorded = o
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
			herr := s.commandHandler(t.ctx, hctx, h, call)
			// Nothing the handler kept may write once it returned.
			t.sealNative()
			if herr != nil {
				var rej *Rejection
				if pastDue(hctx) && !errors.As(herr, &rej) {
					return errTimedOut
				}
				failed = true
				return herr
			}
			out = Outcome{Name: call.Name, Digest: digest, At: c.clock()}
			if err := t.st.PutOutcome(key, out); err != nil {
				return err
			}
			return t.st.SetOutcomeMeta(c.meta(s))
		})
		switch {
		case errors.Is(err, ErrIndeterminate):
			release(false)
			return Outcome{}, errIndeterminate
		case errors.Is(err, errRecorded):
			if recorded.Digest != digest {
				return Outcome{}, errConflict
			}
			return recorded, nil
		case errors.Is(err, errNoRoom) && !expired:
			if err := s.expire(ctx); err != nil {
				return Outcome{}, failInternal(err)
			}
			continue
		case errors.Is(err, errNoRoom):
			if s.opts.Observer != nil {
				s.busy(ctx, "outcomes", "command")
			}
			return Outcome{}, errBusy
		case err == nil:
			release(true)
			return out, nil
		}
		break
	}
	var rej *Rejection
	if errors.As(err, &rej) && validCode(rej.Code) && validMessage(rej.Message) {
		failed = false
		out = Outcome{Name: call.Name, Digest: digest, Rejected: true, Code: rej.Code, Message: rej.Message}
		err = s.updatePurpose(ctx, "rejection", func(t *stateTx) error {
			out.At = c.clock()
			if err := t.st.PutOutcome(key, out); err != nil {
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
		return Outcome{}, errIndeterminate
	}
	f := failInternal(err).(*failure)
	if failed {
		f = &failure{code: f.code, msg: f.msg, reason: f.reason, uncommitted: true}
	}
	return Outcome{}, f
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
func (s *State) readOutcome(ctx context.Context, role Access, key CommandKey, authorize func(name string, access Access) error) (OutcomeStatus, error) {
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
	if !found {
		o, ok, err := s.store.Outcome(ctx, key)
		if err != nil {
			return OutcomeStatus{}, failInternal(err)
		}
		if ok {
			name, found = o.Name, true
			st.State, st.Digest = OutcomeAccepted, o.Digest
			if o.Rejected {
				st.State, st.Code, st.Message = OutcomeRejected, o.Code, o.Message
			}
		}
	}
	if found {
		reg := s.reg.commands[name]
		if reg == nil || reg.access&role == 0 {
			return OutcomeStatus{}, forbidden(errors.New("no command " + name + " admits the peer"))
		}
		if err := authorize(name, reg.access); err != nil {
			return OutcomeStatus{}, err
		}
		return st, nil
	}
	var any Access
	for _, reg := range s.reg.commands {
		any |= reg.access
	}
	if any&role == 0 {
		return OutcomeStatus{}, forbidden(errors.New("no command admits the peer"))
	}
	if err := authorize("", any); err != nil {
		return OutcomeStatus{}, err
	}
	return st, nil
}

// expire drops at most 64 expired outcomes, in a transaction of its own.
func (s *State) expire(ctx context.Context) (result error) {
	c := &s.cmd
	dropped := 0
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
		n, err := t.st.DropOutcomes(before, 64)
		if err != nil {
			return err
		}
		dropped = n
		return t.st.SetOutcomeMeta(c.meta(s))
	})
	if err == nil {
		c.mu.Lock()
		c.stored -= dropped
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
