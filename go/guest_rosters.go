package keywire

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/openvandra/keywire/go/internal/roster"
)

// MaxGuestNetworks bounds Limits.MaxGuestNetworks.
const MaxGuestNetworks = 1 << 20

// ErrGuestNetworksFull is the error OnGuestRosterError is told with when a
// guest of a Network not yet tracked is refused because
// Limits.MaxGuestNetworks Networks are.
var ErrGuestNetworksFull = fmt.Errorf("%w: as many guest Networks are tracked as Limits.MaxGuestNetworks allows", ErrBusy)

// guestRosters are a Node's guest rosters (spec/guest.md): for each guest
// Network it tracks, the revokes, owner-adds, owner-removes and
// genesis-retires that Network's devices pushed, held in memory only
// while used.
type guestRosters struct {
	store   GuestRosterStore
	max     int
	domain  Domain
	now     func() time.Time
	onError func(NetworkID, string, error)

	// changes rises each time any guest roster changes in effect: a
	// Network tracked or forgotten, a batch taking effect. A handshake
	// judged before a change is judged again once its connection is
	// tracked.
	changes atomic.Uint64

	mu sync.Mutex
	// networks are the tracked Networks, and those a handshake is about to
	// track; they count against max.
	networks map[NetworkID]*guestRoster
}

// guestRoster is one Network's guest roster.
type guestRoster struct {
	id NetworkID
	// listed mirrors saved, for GuestNetworks under guestRosters.mu.
	listed atomic.Bool

	mu sync.Mutex
	// saved says the store tracks the Network; an entry not saved is a
	// handshake's reservation.
	saved bool
	// dead says the entry was forgotten, or its reservation abandoned:
	// nothing uses it again.
	dead bool
	// users counts the guest connections and operations holding it; state
	// is held while there are any.
	users int
	// state is the guest roster in effect, never changed in place (a merge
	// makes a copy), nil while not held.
	state *roster.State
}

// guestRosterError is a failure OnGuestRosterError is told of.
type guestRosterError struct {
	code string
	err  error
}

func (e *guestRosterError) Error() string {
	return "keywire: guest roster: " + e.code + ": " + e.err.Error()
}

func (e *guestRosterError) Unwrap() error { return e.err }

func newGuestRosters(cfg Config) (*guestRosters, error) {
	ids, err := cfg.GuestRosters.Networks()
	if err != nil {
		return nil, fmt.Errorf("keywire: Config.GuestRosters: %w", err)
	}
	g := &guestRosters{store: cfg.GuestRosters, max: cfg.Limits.MaxGuestNetworks, domain: cfg.Domain, now: cfg.Roster.now, onError: cfg.OnGuestRosterError, networks: make(map[NetworkID]*guestRoster, len(ids))}
	for _, id := range ids {
		if id == cfg.Network {
			return nil, errors.New("keywire: Config.GuestRosters tracks this Node's own Network")
		}
		if g.networks[id] != nil {
			return nil, errors.New("keywire: Config.GuestRosters lists a Network twice")
		}
		e := &guestRoster{id: id, saved: true}
		e.listed.Store(true)
		g.networks[id] = e
	}
	return g, nil
}

// report tells the application of a failure, with no lock held.
func (g *guestRosters) report(id NetworkID, err error) {
	var re *guestRosterError
	if g.onError == nil || !errors.As(err, &re) {
		return
	}
	g.onError(id, re.code, re.err)
}

// hold returns id's guest roster, loaded and held until release. A Network
// not tracked is reserved when track is set, room permitting, and nil
// otherwise.
func (g *guestRosters) hold(id NetworkID, track bool) (*guestRoster, error) {
	for {
		g.mu.Lock()
		e := g.networks[id]
		if e == nil {
			if !track {
				g.mu.Unlock()
				return nil, nil
			}
			if len(g.networks) >= g.max {
				g.mu.Unlock()
				return nil, &guestRosterError{"full", ErrGuestNetworksFull}
			}
			e = &guestRoster{id: id, state: roster.New([32]byte(id), g.domain)}
			g.networks[id] = e
		}
		g.mu.Unlock()
		e.mu.Lock()
		if e.dead {
			e.mu.Unlock()
			g.drop(e)
			continue
		}
		e.users++
		err := g.loadLocked(e)
		e.mu.Unlock()
		if err != nil {
			g.release(e)
			return nil, err
		}
		return e, nil
	}
}

// holdEntry holds e itself, loaded, until release; false if e is dead.
func (g *guestRosters) holdEntry(e *guestRoster) (bool, error) {
	e.mu.Lock()
	if e.dead {
		e.mu.Unlock()
		return false, nil
	}
	e.users++
	err := g.loadLocked(e)
	e.mu.Unlock()
	if err != nil {
		g.release(e)
		return false, err
	}
	return true, nil
}

func (g *guestRosters) loadLocked(e *guestRoster) error {
	if e.state != nil {
		return nil
	}
	records, err := g.store.Load(e.id)
	if err != nil {
		return &guestRosterError{"load", err}
	}
	if len(records) > roster.MaxRecords || slices.ContainsFunc(records, func(r []byte) bool { return len(r) > roster.MaxEnvelopeSize }) {
		return &guestRosterError{"load", errors.New("keywire: a stored guest roster is over its bounds")}
	}
	state, _, err := roster.RestoreRevocations([32]byte(e.id), records, g.now(), g.domain)
	if err != nil {
		return &guestRosterError{"load", err}
	}
	e.state = state
	return nil
}

// release lets e go: once no one holds it, its state is dropped, and a
// reservation no handshake saved is abandoned.
func (g *guestRosters) release(e *guestRoster) {
	e.mu.Lock()
	e.users--
	idle := e.users == 0
	abandoned := idle && !e.saved && !e.dead
	if abandoned {
		e.dead = true
	}
	if idle {
		e.state = nil
	}
	e.mu.Unlock()
	if abandoned {
		g.drop(e)
	}
}

func (g *guestRosters) drop(e *guestRoster) {
	g.mu.Lock()
	if g.networks[e.id] == e {
		delete(g.networks, e.id)
	}
	g.mu.Unlock()
}

// snapshot returns the guest roster in effect; nil if it is not held or
// is dead.
func (e *guestRoster) snapshot() *roster.State {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dead {
		return nil
	}
	return e.state
}

// isDead reports whether e was forgotten or abandoned.
func (e *guestRoster) isDead() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dead
}

// isSaved reports whether e's Network is tracked.
func (e *guestRoster) isSaved() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.saved
}

// commit tracks e's Network, saving it with no records, if a handshake
// reserved it.
func (g *guestRosters) commit(e *guestRoster) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dead {
		return errHandshake
	}
	if e.saved {
		return nil
	}
	if err := g.store.Save(e.id, [][]byte{}); err != nil {
		return &guestRosterError{"save", err}
	}
	e.saved = true
	e.listed.Store(true)
	g.changes.Add(1)
	return nil
}

// apply merges a pushed batch into e and saves it, then puts it in effect;
// changed says the guest roster changed. A batch refused changes nothing.
func (g *guestRosters) apply(e *guestRoster, records [][]byte) (changed bool, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dead {
		return false, errRefusedQuietly
	}
	if err := g.loadLocked(e); err != nil {
		return false, err
	}
	next := e.state.Clone()
	result, err := next.ApplyRevocations(records, g.now())
	if err != nil {
		var re *roster.Error
		if errors.As(err, &re) {
			return false, &guestRosterError{string(re.Code), err}
		}
		return false, &guestRosterError{"decode", err}
	}
	for i, in := range result.Results {
		if !in.Accepted {
			return false, &guestRosterError{string(in.Code), fmt.Errorf("keywire: record %d of the batch: %s", i, in.Code)}
		}
	}
	if !result.Changed {
		return false, nil
	}
	if err := g.store.Save(e.id, next.Records()); err != nil {
		return false, &guestRosterError{"save", err}
	}
	e.state = next
	g.changes.Add(1)
	return true, nil
}

// errRefusedQuietly refuses a batch for a Network forgotten meanwhile,
// whose connections are closing: no failure to report.
var errRefusedQuietly = errors.New("keywire: the guest Network was forgotten")

// forget deletes id from the store, then from memory.
func (g *guestRosters) forget(id NetworkID) error {
	g.mu.Lock()
	e := g.networks[id]
	g.mu.Unlock()
	if e == nil {
		return nil
	}
	e.mu.Lock()
	if e.dead {
		e.mu.Unlock()
		return nil
	}
	if err := g.store.Delete(id); err != nil {
		e.mu.Unlock()
		return &guestRosterError{"delete", err}
	}
	e.dead, e.saved, e.state = true, false, nil
	e.listed.Store(false)
	g.changes.Add(1)
	e.mu.Unlock()
	g.drop(e)
	return nil
}

// list returns the tracked Networks, sorted.
func (g *guestRosters) list() []NetworkID {
	g.mu.Lock()
	defer g.mu.Unlock()
	ids := make([]NetworkID, 0, len(g.networks))
	for id, e := range g.networks {
		if e.listed.Load() {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, func(a, b NetworkID) int { return bytes.Compare(a[:], b[:]) })
	return ids
}

// verify verifies st, already checked (statement checks 1 to 6), against
// id's guest roster with proof merged into a copy.
func (g *guestRosters) verify(id NetworkID, st Statement, proof [][]byte) (Peer, error) {
	e, err := g.hold(id, false)
	if err != nil {
		g.report(id, err)
		return Peer{}, errors.Unwrap(err)
	}
	if e == nil {
		return Peer{}, &StatementError{Code: "untracked"}
	}
	defer g.release(e)
	state := e.snapshot()
	e.mu.Lock()
	saved := e.saved
	e.mu.Unlock()
	if state == nil || !saved {
		return Peer{}, &StatementError{Code: "untracked"}
	}
	if len(proof) == 0 || len(proof) > roster.MaxSignerProof || slices.ContainsFunc(proof, func(r []byte) bool { return len(r) < roster.MinEnvelopeSize || len(r) > roster.MaxEnvelopeSize }) {
		return Peer{}, &StatementError{Code: string(roster.CodeProof)}
	}
	now := g.now()
	merged := state.Clone()
	result, err := merged.Apply(proof, now)
	if err != nil || slices.ContainsFunc(result.Results, func(r roster.InputResult) bool { return !r.Accepted }) {
		return Peer{}, &StatementError{Code: string(roster.CodeProof)}
	}
	who, err := merged.StatementSigner(st.Signer, now)
	if err != nil {
		return Peer{}, statementError(err)
	}
	return signatoryPeer(who), nil
}

// admits reports whether records, merged into a copy of the guest roster
// in effect, admit key as a member unexpired at now.
func (e *guestRoster) admits(records [][]byte, key Key, now time.Time) bool {
	state := e.snapshot()
	if state == nil {
		return false
	}
	merged, err := mergeCredentials(state.Clone(), records, now)
	if err != nil {
		return false
	}
	_, ok := unexpiredMember(merged, key, now)
	return ok
}

// VerifyGuestStatement verifies st as a statement of purpose by a device of
// the guest Network network, against the revocations its devices pushed
// to this Node (spec/guest.md): the proof (Roster.SignerProof of the
// signer's roster) is merged into a copy of network's guest roster, so a
// signer that Network revoked, or whose owner it removed, fails. A Network
// this Node does not track fails "untracked". The error is a
// *StatementError, but for the store's own error when the guest roster
// does not load. Unlike VerifyStatementProof, it sees the revocations the
// Node learned.
func (n *Network) VerifyGuestStatement(network NetworkID, st Statement, purpose string, proof [][]byte) (Peer, error) {
	if err := roster.CheckStatement(st.internal(), [32]byte(network), purpose, n.cfg.Domain); err != nil {
		return Peer{}, statementError(err)
	}
	g := n.cfg.guestRosters
	if g == nil || network == n.cfg.Network {
		return Peer{}, &StatementError{Code: "untracked"}
	}
	return g.verify(network, st, proof)
}

// GuestNetworks returns the guest Networks this Node tracks, sorted: at
// most Limits.MaxGuestNetworks, or as many as Config.GuestRosters held
// when New opened it if that was more and too few have been forgotten
// since. It is empty for a Node that tracks none.
func (n *Network) GuestNetworks() []NetworkID {
	if n.cfg.guestRosters == nil {
		return []NetworkID{}
	}
	return n.cfg.guestRosters.list()
}

// ForgetGuestNetwork forgets the guest Network network: it deletes its
// guest roster from Config.GuestRosters, and on success from memory, and
// closes its guests' connections. Call it once no share granted to network
// is honoured any longer: the revocations learned from its devices are
// gone, and a later guest of network with a share tracks it again from
// none, so a device it revoked before gets in until a current device of it
// connects again. A store error changes nothing and is returned.
func (n *Network) ForgetGuestNetwork(network NetworkID) error {
	g := n.cfg.guestRosters
	if g == nil {
		return nil
	}
	if err := g.forget(network); err != nil {
		g.report(network, err)
		return errors.Unwrap(err)
	}
	if n.cfg.forgetting != nil {
		n.cfg.forgetting()
	}
	n.closeGuestNetwork(network, func(*Conn) bool { return true })
	return nil
}

// closeGuestNetwork closes the connections of guests of network that
// refuse says to.
func (n *Network) closeGuestNetwork(network NetworkID, refuse func(*Conn) bool) {
	n.mu.Lock()
	var conns []*Conn
	for c := range n.conns {
		if c.peer.Role == RoleGuest && !c.peer.Guest.Anonymous && c.peer.Guest.Network == network {
			conns = append(conns, c)
		}
	}
	n.mu.Unlock()
	closed := false
	for _, c := range conns {
		if refuse(c) {
			if c.observer != nil {
				c.terminalObserved("revoked")
			}
			_ = c.Close()
			closed = true
		}
	}
	if closed {
		n.raiseFeeds()
	}
}

// guestAdmitted reports whether c's guest is still admitted by its
// Network's guest roster now, loading it if no one holds it; a guest of a
// Network not tracked is, one whose guest roster was forgotten or does
// not load is not.
func (n *Network) guestAdmitted(c *Conn) bool {
	g := n.cfg.guestRosters
	guest := c.peer.Guest
	if g == nil || guest == nil || guest.Anonymous {
		return true
	}
	if guest.roster != nil && guest.roster.isDead() {
		return false
	}
	e, err := g.hold(guest.Network, false)
	if err != nil {
		g.report(guest.Network, err)
		return false
	}
	if e == nil {
		return true
	}
	defer g.release(e)
	return e.admits(guest.credentials, c.peer.Key, time.Now())
}

// judgedStale reports whether c's guest, a Network guest, was judged
// before a guest roster changed: it is to be judged again.
func (n *Network) judgedStale(c *Conn) bool {
	g, guest := n.cfg.guestRosters, c.peer.Guest
	return g != nil && guest != nil && !guest.Anonymous && g.changes.Load() != guest.gen
}

// releaseGuest lets go of the guest roster a refused guest's handshake
// held.
func releaseGuest(cfg Config, peer Peer) {
	if peer.Guest != nil && peer.Guest.roster != nil {
		cfg.guestRosters.release(peer.Guest.roster)
		peer.Guest.roster = nil
	}
}
