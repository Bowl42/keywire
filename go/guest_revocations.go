package keywire

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"sync/atomic"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/strictpb"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// serviceRevocations is the core service on which a Network guest pushes
// its revocation set to the Node it is a guest of (spec/guest.md).
const serviceRevocations = 8

const (
	// maxRevocationFrame bounds one GuestRevocations message.
	maxRevocationFrame = 64 * 1024
	// revocationTimeout bounds one push, at either end.
	revocationTimeout = 10 * time.Second
	// revocationDebounce is how long a guest waits after its roster last
	// changed before it pushes again.
	revocationDebounce = 500 * time.Millisecond
)

// pushRevocations turns the guest side's pushes off, for a test of a guest
// that pushes nothing.
var pushRevocations = func() *atomic.Bool {
	var b atomic.Bool
	b.Store(true)
	return &b
}()

// errRevocationDecode is a batch that does not decode within its bounds.
var errRevocationDecode = errors.New("keywire: a revocation batch out of its form or bounds")

var closedRevocations = strictpb.Closed{Most: func(protoreflect.FieldDescriptor) int { return roster.MaxBatch }}

// revocationBatches splits a revocation set, in its order, into batches of
// at most 512 records and 65536 encoded bytes.
func revocationBatches(records [][]byte) [][][]byte {
	var batches [][][]byte
	var batch [][]byte
	size := 0
	for _, r := range records {
		n := protowire.SizeTag(1) + protowire.SizeBytes(len(r))
		if len(batch) == roster.MaxBatch || size+n > maxRevocationFrame {
			batches = append(batches, batch)
			batch, size = nil, 0
		}
		batch = append(batch, r)
		size += n
	}
	if len(batch) != 0 {
		batches = append(batches, batch)
	}
	return batches
}

// readRevocations reads one batch; io.EOF is the end of the push, between
// batches.
func readRevocations(r io.Reader) ([][]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > maxRevocationFrame {
		return nil, errRevocationDecode
	}
	b := make([]byte, int(size))
	if _, err := io.ReadFull(r, b); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	var m wirepb.GuestRevocations
	if closedRevocations.Unmarshal(b, &m) != nil || len(m.Records) == 0 {
		return nil, errRevocationDecode
	}
	for _, record := range m.Records {
		if len(record) < roster.MinEnvelopeSize || len(record) > roster.MaxEnvelopeSize {
			return nil, errRevocationDecode
		}
	}
	return m.Records, nil
}

func writeRevocations(w io.Writer, records [][]byte) error {
	b, err := proto.Marshal(&wirepb.GuestRevocations{Records: records})
	if err != nil {
		return err
	}
	if len(b) > maxRevocationFrame {
		return errRevocationDecode
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(b)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// revocationService takes a guest's pushes on its connection, one at a
// time.
func (n *Network) revocationService(c *Conn) func(*mux.Stream) {
	return func(st *mux.Stream) {
		if c.pushing.Swap(true) {
			st.Reset(mux.CodeRefused)
			return
		}
		go func() {
			defer c.pushing.Store(false)
			select {
			case <-c.tracked:
				n.servePush(c, st)
			case <-c.Done():
				st.Reset(CodeCancel)
			}
		}()
	}
}

// servePush merges each batch of a push into the guest's Network's guest
// roster, saved before it takes effect, and closes the guests it no longer
// admits.
func (n *Network) servePush(c *Conn, st *mux.Stream) {
	_ = st.SetDeadline(time.Now().Add(revocationTimeout))
	g, guest := n.cfg.guestRosters, c.peer.Guest
	if g == nil || guest.roster == nil {
		st.Reset(mux.CodeRefused)
		return
	}
	if n.cfg.revocationStarted != nil {
		n.cfg.revocationStarted()
	}
	// The push holds its connection's own guest roster, never another
	// found by the Network's id (one a Forget and a new tracking put in its
	// place), from the stream's receipt to its end, whenever its
	// connection closes. One forgotten meanwhile refuses the push.
	e := guest.roster
	ok, err := g.holdEntry(e)
	if err != nil {
		g.report(guest.Network, err)
		st.Reset(mux.CodeRefused)
		return
	}
	if !ok {
		st.Reset(mux.CodeRefused)
		return
	}
	defer g.release(e)
	for {
		records, err := readRevocations(st)
		if errors.Is(err, io.EOF) {
			_ = st.CloseWrite()
			return
		}
		if errors.Is(err, errRevocationDecode) {
			// Told before the guest is: the batch is refused already.
			g.report(guest.Network, &guestRosterError{"decode", err})
			st.Reset(mux.CodeRefused)
			return
		}
		if err != nil {
			st.Reset(CodeCancel)
			return
		}
		if n.cfg.revocationReceived != nil {
			n.cfg.revocationReceived()
		}
		changed, err := g.apply(e, records)
		if err != nil {
			g.report(guest.Network, err)
			st.Reset(mux.CodeRefused)
			return
		}
		if changed {
			n.closeGuestNetwork(guest.Network, func(live *Conn) bool { return !n.guestAdmitted(live) })
		}
	}
}

// guestPusher pushes a Network guest's revocation set on its connection
// with a share: once connected, and again as its roster changes.
type guestPusher struct {
	c        *Conn
	roster   *Roster
	changed  chan struct{}
	debounce time.Duration
	// retires says the Node stated it reads genesis-retire records: one
	// that does not refuses the whole set for one record it cannot read,
	// so it is pushed the set without them.
	retires bool
}

func startGuestPusher(c *Conn, r *Roster) *guestPusher {
	return startPusher(c, r, c.features&featureGenesisRetire != 0)
}

func startPusher(c *Conn, r *Roster, retires bool) *guestPusher {
	p := &guestPusher{c: c, roster: r, changed: make(chan struct{}, 1), debounce: revocationDebounce, retires: retires}
	go p.run()
	return p
}

// notify says the roster may have changed.
func (p *guestPusher) notify() {
	select {
	case p.changed <- struct{}{}:
	default:
	}
}

func (p *guestPusher) run() {
	last := p.roster.revocations(p.retires)
	p.push(last)
	for {
		select {
		case <-p.c.Done():
			return
		case <-p.changed:
		}
		timer := time.NewTimer(p.debounce)
	wait:
		for {
			select {
			case <-p.c.Done():
				timer.Stop()
				return
			case <-p.changed:
				timer.Reset(p.debounce)
			case <-timer.C:
				break wait
			}
		}
		set := p.roster.revocations(p.retires)
		if slices.EqualFunc(set, last, bytes.Equal) {
			continue
		}
		// A push that fails is not tried again until the set changes.
		last = set
		p.push(set)
	}
}

// push writes set in batches and waits for the Node to take them all.
func (p *guestPusher) push(set [][]byte) {
	if len(set) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), revocationTimeout)
	defer cancel()
	st, err := p.c.openServiceStream(ctx, serviceRevocations)
	if err != nil {
		return
	}
	_ = st.SetDeadline(time.Now().Add(revocationTimeout))
	for _, batch := range revocationBatches(set) {
		if writeRevocations(st, batch) != nil {
			st.Reset(CodeCancel)
			return
		}
	}
	if st.CloseWrite() != nil {
		st.Reset(CodeCancel)
		return
	}
	// The Node sends nothing: it closes its side once every batch took
	// effect, or resets the stream.
	if _, err := st.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		st.Reset(CodeCancel)
	}
}

// revocations is the roster's revocation set, in the order it is pushed,
// with genesis-retires or without.
func (r *Roster) revocations(retires bool) [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state.Revocations(retires)
}

// notifyGuestPushers tells this Network's guest connections with a share
// that its roster changed.
func (n *Network) notifyGuestPushers() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for c := range n.conns {
		if c.pusher != nil {
			c.pusher.notify()
		}
	}
}
