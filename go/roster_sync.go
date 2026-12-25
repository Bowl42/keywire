package keywire

import (
	"context"
	"io"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
)

const rosterSyncTimeout = 10 * time.Second

type rosterSync struct {
	roster  *Roster
	timeout time.Duration
	slots   chan struct{}
	runner  syncRunner
	// services says the connection has featureNamedServices: summaries carry
	// the digests of the records services sign. Without it neither side
	// sends those records or takes the digests, which an earlier version
	// refuses with the whole exchange, revokes included.
	services bool
}

func newRosterSync(r *Roster) *rosterSync {
	return &rosterSync{roster: r, timeout: rosterSyncTimeout, slots: make(chan struct{}, 2)}
}

func (s *rosterSync) serve(st *mux.Stream) {
	select {
	case s.slots <- struct{}{}:
		go func() {
			defer func() { <-s.slots }()
			s.run(st, false)
		}()
	default:
		st.Reset(CodeCancel)
	}
}

func (s *rosterSync) run(st *mux.Stream, opener bool) {
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	s.runContext(ctx, st, opener)
}

func (s *rosterSync) runContext(ctx context.Context, st *mux.Stream, opener bool) {
	stop := context.AfterFunc(ctx, func() { st.Reset(CodeCancel) })
	defer stop()
	if err := s.exchange(st, opener); err != nil {
		st.Reset(CodeCancel)
	}
}

func (s *rosterSync) exchange(st *mux.Stream, opener bool) error {
	if opener {
		if err := writeRosterFrame(st, s.roster.summary(s.services)); err != nil {
			return err
		}
		if err := s.receive(st); err != nil {
			return err
		}
	}
	summary, err := readRosterSummary(st)
	if err != nil {
		return err
	}
	if len(summary.ServiceDigests) != 0 && !s.services {
		return errRosterSync
	}
	if err := writeRosterRecords(st, s.roster.differingRecords(summary, s.services)); err != nil {
		return err
	}
	if !opener {
		if err := writeRosterFrame(st, s.roster.summary(s.services)); err != nil {
			return err
		}
		if err := s.receive(st); err != nil {
			return err
		}
	}
	if err := st.CloseWrite(); err != nil {
		return err
	}
	var extra [1]byte
	if n, err := st.Read(extra[:]); n != 0 || err != io.EOF {
		return errRosterSync
	}
	return nil
}

func (s *rosterSync) receive(st *mux.Stream) error {
	records, err := readRosterRecords(st)
	if err != nil {
		return err
	}
	return s.roster.applySyncRecords(records)
}

func (s *rosterSync) initiate(c *Conn) {
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	st, err := c.openServiceStream(ctx, 1)
	if err == nil {
		s.runContext(ctx, st, true)
	}
}
