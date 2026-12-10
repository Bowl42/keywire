package state

import "context"

// NewLiveAsStore is the live store run as a Store, staging and publishing
// as the State does, for the conformance suite.
func NewLiveAsStore() Store {
	l, _ := newLiveStore(DefaultLimits())
	return &liveAsStore{l: l}
}

type liveAsStore struct {
	l *liveStore
}

func (s *liveAsStore) Open(context.Context) ([16]byte, error) { return s.l.s.epoch, nil }
func (s *liveAsStore) Update(ctx context.Context, fn func(StoreTx) error) error {
	t := s.l.begin()
	if err := fn(t); err != nil {
		return err
	}
	s.l.publish(t)
	return nil
}
func (s *liveAsStore) ReadRows(_ context.Context, c string, after uint64, limit, maxBytes int) (Page, error) {
	return s.l.read(c, after, limit, maxBytes), nil
}
func (s *liveAsStore) OutcomeResult(_ context.Context, key CommandKey) (Outcome, []byte, bool, error) {
	s.l.mu.RLock()
	defer s.l.mu.RUnlock()
	o, ok := s.l.s.outcomes[key]
	return o, s.l.s.results[key], ok, nil
}
func (s *liveAsStore) Outcome(_ context.Context, key CommandKey) (Outcome, bool, error) {
	s.l.mu.RLock()
	defer s.l.mu.RUnlock()
	o, ok := s.l.s.outcomes[key]
	return o, ok, nil
}
func (s *liveAsStore) Close() error { return nil }
