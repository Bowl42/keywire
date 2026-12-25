package group

import (
	"context"
	"fmt"

	"github.com/openvandra/keywire/go/consensus"
)

// host is the kernel as the plugin sees it. The plugin calls it from
// inside Tick, Recv and Propose, with n.mu held.
type host struct{ n *Node }

var _ consensus.Host = host{}

func (h host) Send(to uint64, msg []byte) { h.n.cfg.Transport.Send(to, envelope(kindRaft, msg)) }

func (h host) Status(s consensus.Status) { h.n.status = s }

func (h host) ReadIndex(ctx []byte, index uint64) { h.n.readIndex(string(ctx), index) }

func (h host) Committed(ents []consensus.Entry) { h.n.committed(ents) }

func (h host) Fetch(from uint64, ref consensus.SnapshotRef) error { return h.n.fetch(from, ref) }

func (h host) Install(ref consensus.SnapshotRef) error { return h.n.install(ref) }

func (h host) Leads(id, raft, term uint64) bool { return h.n.vouched(id, raft, term) }

// Failed stops the kernel with its plugin: a Node whose log failed is not
// fresh and answers nothing until it is restarted.
func (h host) Failed(err error) { h.n.fail(fmt.Errorf("group: consensus log: %w", err)) }

// applied is one proposal's outcome, to answer its waiters once the
// batch is durable.
type applied struct {
	key string
	res Result
	dig string
}

// committed applies entries in order in one transaction of the store,
// with the index applied, skipping indexes already applied. Waiters are
// answered only once that transaction is durable.
func (n *Node) committed(ents []consensus.Entry) {
	if n.failed != nil || len(ents) == 0 {
		return
	}
	epoch := n.cons.Status().Epoch
	fresh := false
	if n.m == nil || n.m.Epoch() != epoch {
		// Only an epoch started from an empty state sends entries before
		// a snapshot, and those start at index 1.
		if ents[0].Index != 1 {
			n.fail(fmt.Errorf("group: entry %d of epoch %v before its snapshot", ents[0].Index, epoch))
			return
		}
		n.m, fresh = n.cfg.Store.New(epoch), true
	}
	s := n.cons.Status()
	var done []applied
	for _, e := range ents {
		if e.Index <= n.m.Applied() {
			continue
		}
		if s.Leads && e.Term == s.Term {
			n.readyTerm = e.Term
		}
		n.snapBytes += len(e.Data)
		if op, result, ok := n.m.Apply(e.Index, e.Data); ok {
			done = append(done, applied{op.Key, result, op.Digest})
		}
		if e.Index%hashEvery == 0 {
			n.remember()
		}
	}
	var err error
	if fresh {
		err = n.cfg.Store.Save(context.Background(), n.m)
	} else {
		err = n.cfg.Store.Flush(context.Background(), n.m)
	}
	if err == nil && fresh && n.join != nil {
		err = n.joined()
	}
	if err == nil {
		err = n.saveHashes()
	}
	if err == nil {
		// A change applied that gives this witness another role.
		err = n.asWitness(n.cons.Members(), true)
	}
	if err != nil {
		n.fail(err)
		return
	}
	for _, a := range done {
		n.answer(a)
	}
	n.serveReads()
	n.maybeSnapshot()
}

// fetch makes sure the snapshot ref names is here and is the state it
// names. A blob not yet here is fetched in the background and the
// snapshot refused for now: raft sends it again, and by then it is.
func (n *Node) fetch(from uint64, ref consensus.SnapshotRef) error {
	body, ok := n.snaps.get(ref.Digest)
	if !ok {
		n.snaps.download(n, from, ref.Digest)
		return errNotYet
	}
	_, err := n.validSnapshot(body, ref)
	return err
}

// validSnapshot decodes a fetched body and checks it is the state ref
// names, in a valid configuration.
func (n *Node) validSnapshot(body []byte, ref consensus.SnapshotRef) (Machine, error) {
	m, err := n.cfg.Store.Decode(body)
	if err != nil {
		return nil, fmt.Errorf("group: snapshot: %w", err)
	}
	if m.Epoch() != ref.Epoch || m.Applied() != ref.Index {
		return nil, fmt.Errorf("group: snapshot at %v/%d, its ref says %v/%d", m.Epoch(), m.Applied(), ref.Epoch, ref.Index)
	}
	if err := Validate(ref.Members); err != nil {
		return nil, fmt.Errorf("group: snapshot configuration: %w", err)
	}
	return m, nil
}

// contains says whether the applied state already holds ref's: the
// state never goes back, and the entries after ref up to the applied
// index, delivered again, are skipped.
func (n *Node) contains(ref consensus.SnapshotRef) bool {
	return n.m != nil && n.m.Epoch() == ref.Epoch && ref.Index <= n.m.Applied()
}

// install makes a fetched snapshot the applied state, with its index, in
// one transaction. One the state contains, which a kernel ahead of its
// log after a crash may be sent, is checked and kept like any other, as
// the log will name it, and leaves the state as it is.
func (n *Node) install(ref consensus.SnapshotRef) error {
	body, ok := n.snaps.get(ref.Digest)
	if !ok {
		return errNotYet
	}
	m, err := n.validSnapshot(body, ref)
	if err == nil {
		err = n.asWitness(ref.Members, true)
	}
	if err != nil {
		return err
	}
	if err := n.snaps.keep(ref.Digest); err != nil {
		n.failed = err
		return err
	}
	if n.contains(ref) {
		return nil
	}
	if err := n.cfg.Store.Save(context.Background(), m); err != nil {
		n.failed = err
		return err
	}
	if n.join != nil {
		if err := n.joined(); err != nil {
			n.failed = err
			return err
		}
	}
	n.m, n.lastSnap, n.snapBytes = m, ref.Index, 0
	if m.Applied()%hashEvery == 0 {
		n.remember()
	}
	return nil
}
