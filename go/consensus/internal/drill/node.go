package drill

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/openvandra/keywire/go/consensus"
	"github.com/openvandra/keywire/go/consensus/raft"
)

// Net is what a Node reaches its peers through: consensus messages,
// kernel calls (gossip, blobs, recovery queries) and a clock that keeps
// counting while a machine sleeps.
type Net interface {
	Send(from, to uint64, msg []byte)
	Reachable(from uint64) []*Node
	Now() time.Duration
}

// Kernel periods, in plugin ticks of 200 ms.
const (
	gossipEvery = 5  // 1 s
	stampEvery  = 50 // 10 s
	maxStampAge = time.Hour
	// State hashes are kept at every 8th applied index, the last 64 of
	// them: two Nodes are compared only within that window of about 512
	// indexes, so one that lags further is compared once it catches up.
	keptHashes = 64
	hashEvery  = 8
	maxPending = 1024
	maxReads   = 1024
	waitFor    = 30 * time.Second
)

// ErrExpired answers a write or read whose outcome did not arrive in
// time: its proposal may have been lost with a leader. A write may be
// retried under the same op.
var ErrExpired = errors.New("drill: no answer in time; retry under the same op")

// ErrJoining refuses a linear read on a Node that has not installed the
// epoch it joined.
var ErrJoining = errors.New("drill: joining an epoch; its state has not arrived")

// ErrDropped answers a read the Node dropped when it changed epoch.
var ErrDropped = errors.New("drill: read dropped by a change of configuration")

// Node is one member's kernel: it owns the document, its own restriction
// store and the recovery ledger, and drives its consensus plugin.
type Node struct {
	ID  uint64
	net Net
	// dir is where the consensus plugin keeps its log.
	dir  string
	cons consensus.Plugin

	// Persisted, as if on disk.
	doc       *Doc
	store     map[string]Restriction
	recovered map[string]Recovery
	blobs     map[[32]byte][]byte
	blobOrder [][32]byte
	// pinned is the blob of the plugin's stored snapshot: never evicted.
	pinned [32]byte
	// staged holds blobs fetched for a snapshot raft has not accepted
	// yet, apart from this Node's own.
	staged     map[[32]byte][]byte
	stageOrder [][32]byte
	// joining is the epoch this Node adopted and whose snapshot it has
	// not installed yet; until then its document stays the old one.
	joining consensus.Epoch

	// SnapEvery is how many applied entries trigger a kernel snapshot.
	SnapEvery uint64
	lastSnap  uint64
	snapConf  string

	// Volatile: lost on restart.
	ticks     int
	status    consensus.Status
	readyTerm uint64
	pending   map[string]*Pending
	reads     map[string]*Read
	stamp     *Stamp
	round     *round
	hashes    map[uint64][32]byte
	Diverged  bool
	// Discarded lists, after adopting a higher epoch, the ops this Node
	// held that the winner does not (restrictions excepted, as they are
	// kept); Lost gives the applied index ranges, complete even where
	// the ops are no longer known.
	Discarded []string
	Lost      []Span
	readSeq   int
	installs  int
}

// Pending is a write waiting for its entry to be applied.
type Pending struct {
	Op     string
	Done   bool
	Result Result
	// Err is set, with Done, when the outcome is unknown.
	Err      error
	digest   string
	deadline time.Duration
}

// NewNode returns a Node that has not joined a group.
func NewNode(id uint64, net Net, dir string) *Node {
	n := &Node{
		ID:        id,
		net:       net,
		dir:       dir,
		store:     map[string]Restriction{},
		recovered: map[string]Recovery{},
		blobs:     map[[32]byte][]byte{},
		staged:    map[[32]byte][]byte{},
		SnapEvery: 10000,
	}
	n.volatile()
	return n
}

// volatile drops what a restart loses; reads and writes in flight are
// answered, not left hanging.
func (n *Node) volatile() {
	for _, r := range n.reads {
		r.Done, r.Err = true, ErrDropped
	}
	for _, p := range n.pending {
		p.Done, p.Err = true, ErrExpired
	}
	n.cons = raft.New(n, raft.LAN)
	n.pending = map[string]*Pending{}
	n.reads = map[string]*Read{}
	n.hashes = map[uint64][32]byte{}
	n.stamp, n.round, n.readyTerm, n.status = nil, nil, 0, consensus.Status{}
}

// Form creates the first configuration (the end of a person's init).
func (n *Node) Form(epoch consensus.Epoch, members []consensus.Member) error {
	n.doc = newDoc(epoch)
	ref := n.snapshot()
	n.pinned = ref.Digest
	return n.cons.Start(consensus.Start{Dir: n.dir, Epoch: epoch, Self: n.ID, Members: members, Snapshot: ref, Force: true})
}

// Crash drops everything not persisted; Restart resumes from the log.
func (n *Node) Crash() { n.cons.Stop(); n.volatile() }

// Restart starts the consensus plugin again from its log and the applied
// index the kernel kept; a Node still joining an epoch has applied
// nothing of its log.
func (n *Node) Restart() error {
	if n.joining != (consensus.Epoch{}) {
		return n.cons.Start(consensus.Start{Dir: n.dir, Epoch: n.joining, Self: n.ID})
	}
	return n.cons.Start(consensus.Start{Dir: n.dir, Epoch: n.doc.Epoch, Self: n.ID, Applied: n.doc.Applied})
}

func (n *Node) isJoining() bool { return n.joining != (consensus.Epoch{}) }

// epoch is the epoch this Node is in: the one it is joining, if any.
func (n *Node) epoch() consensus.Epoch {
	if n.isJoining() {
		return n.joining
	}
	return n.doc.Epoch
}

// Woke is called when the machine wakes; with a sleep-counting clock the
// stamp's age is still right and nothing is discarded.
func (n *Node) Woke() {}

// Doc returns the applied document (read-only for callers).
func (n *Node) Doc() *Doc { return n.doc }

// Consensus is the plugin's status.
func (n *Node) Consensus() consensus.Status { return n.cons.Status() }

// Role is this Node's role in the group it knows.
func (n *Node) Role() consensus.Role { return n.Consensus().Role }

// Ready reports whether this Node leads and has applied an entry of its
// own term, so it may serve reads and act on pending work.
func (n *Node) Ready() bool {
	s := n.cons.Status()
	return s.Leads && n.readyTerm == s.Term
}

// Tick advances the plugin by one tick and runs the kernel's periodic
// work.
func (n *Node) Tick() {
	n.ticks++
	n.cons.Tick()
	if n.ticks%gossipEvery == 0 {
		n.gossipStatus()
		n.resendRestrictions()
		n.witnessHandOver()
	}
	if n.ticks%stampEvery == 0 {
		n.refreshStamp()
	}
	n.expire()
}

// expire answers writes and reads past their deadline, so lost
// proposals never hold a slot.
func (n *Node) expire() {
	now := n.net.Now()
	for op, p := range n.pending {
		if now > p.deadline {
			p.Done, p.Err = true, ErrExpired
			delete(n.pending, op)
		}
	}
	for c, r := range n.reads {
		if now > r.deadline {
			r.Done, r.Err = true, ErrExpired
			delete(n.reads, c)
		}
	}
}

// Write proposes a command; the answer is what applying it produced. An
// op the ledger holds is answered from it at once: its result for the
// same payload, op_conflict for another. Otherwise each payload of an op
// waits until an entry for the op applies, so the one committed first
// wins wherever it was submitted. A joining Node refuses. A retry
// re-sends and returns the same waiter, whose deadline it neither
// extends nor, if the re-send fails, cancels.
func (n *Node) Write(c Command) (*Pending, error) {
	// A joining Node's ledger is the one its epoch replaces: an op it
	// holds may be discarded.
	if n.isJoining() {
		return nil, ErrJoining
	}
	dig := c.digest()
	if won, ok := n.doc.Ops[c.Op]; ok {
		return &Pending{Op: c.Op, Done: true, Result: answer(won, dig), digest: dig}, nil
	}
	key := pendingKey(c.Op, dig)
	p, retry := n.pending[key]
	if !retry && len(n.pending) >= maxPending {
		return nil, errors.New("drill: too many writes in flight")
	}
	if !retry {
		// Registered first: a single voter commits inside Propose.
		p = &Pending{Op: c.Op, digest: dig, deadline: n.net.Now() + waitFor}
		n.pending[key] = p
	}
	if _, err := n.cons.Propose(c.encode()); err != nil {
		if !retry && !p.Done {
			delete(n.pending, key)
		}
		if errors.Is(err, consensus.ErrStopped) {
			return nil, consensus.ErrNoQuorum
		}
		return nil, err
	}
	return p, nil
}

func pendingKey(op, digest string) string { return op + "\x00" + digest }

// answer is what a waiter for payload digest gets once won holds its op.
func answer(won Result, digest string) Result {
	if won.Digest != digest {
		return Result{Code: OpConflict, Digest: digest}
	}
	return won
}

// Host side of consensus/1.

func (n *Node) Fetch(from uint64, ref consensus.SnapshotRef) error {
	body, held := n.blobs[ref.Digest]
	if !held {
		body, held = n.staged[ref.Digest]
	}
	if !held {
		var err error
		if body, err = n.fetch(from, ref.Digest); err != nil {
			return err
		}
	}
	if err := validSnapshot(body, ref); err != nil {
		return err
	}
	if held {
		return nil
	}
	// Staged apart: snapshots raft goes on to reject never evict this
	// Node's own blobs. The plugin steps the message right after, so the
	// two most recent suffice.
	n.stageOrder = keep(n.staged, n.stageOrder, ref.Digest, body, [32]byte{})
	return nil
}

// keepBlob stores a snapshot blob of this Node's, keeping the two most
// recent and the stored snapshot's.
func (n *Node) keepBlob(d [32]byte, body []byte) {
	n.blobOrder = keep(n.blobs, n.blobOrder, d, body, n.pinned)
}

// keep adds body to a cache of two, never evicting pin.
func keep(m map[[32]byte][]byte, order [][32]byte, d [32]byte, body []byte, pin [32]byte) [][32]byte {
	order = append(slices.DeleteFunc(order, func(x [32]byte) bool { return x == d }), d)
	m[d] = body
	for i := 0; len(order) > 2 && i < len(order); {
		if order[i] == pin {
			i++
			continue
		}
		delete(m, order[i])
		order = slices.Delete(order, i, i+1)
	}
	return order
}

func (n *Node) Send(to uint64, msg []byte) { n.net.Send(n.ID, to, msg) }

func (n *Node) Status(s consensus.Status) { n.status = s }

// Failed needs nothing here: the drill never fails a disk.
func (n *Node) Failed(error) {}

// Leads vouches for no leader: the drill gossips no leader.
func (n *Node) Leads(uint64, uint64, uint64) bool { return false }

// Committed applies entries in order, skipping any index already applied.
func (n *Node) Committed(entries []consensus.Entry) {
	if n.joining != (consensus.Epoch{}) && len(entries) > 0 {
		// Only an epoch started from an empty state sends entries before
		// a snapshot, and those start at index 1.
		if entries[0].Index != 1 {
			panic(fmt.Sprintf("drill: entry %d of epoch %v before its snapshot", entries[0].Index, n.joining))
		}
		n.doc, n.joining = newDoc(n.joining), consensus.Epoch{}
	}
	for _, e := range entries {
		if e.Index <= n.doc.Applied {
			continue
		}
		n.doc.Applied = e.Index
		if s := n.cons.Status(); s.Leads && e.Term == s.Term {
			n.readyTerm = e.Term
		}
		if c, ok := decodeCommand(e.Data); ok {
			n.doc.apply(e.Index, c)
			// The op is decided: every payload waiting on it is answered
			// by what the ledger kept, even one whose own entry was lost.
			won := n.doc.Ops[c.Op]
			for k, p := range n.pending {
				if p.Op == c.Op {
					p.Done, p.Result = true, answer(won, p.digest)
					delete(n.pending, k)
				}
			}
		}
		if e.Index%hashEvery == 0 {
			n.remember()
		}
	}
	n.serveReads()
	n.maybeSnapshot()
}

// maybeSnapshot takes a snapshot every SnapEvery entries, and after every
// membership change: raft refuses a snapshot whose configuration does not
// hold the receiver, so a member just added could not catch up from an
// older one.
func (n *Node) maybeSnapshot() {
	conf := fmt.Sprint(n.cons.Members())
	if n.doc.Applied-n.lastSnap < n.SnapEvery && conf == n.snapConf {
		return
	}
	ref := n.snapshot()
	if err := n.cons.Compact(ref); err == nil {
		n.lastSnap, n.snapConf, n.pinned = ref.Index, conf, ref.Digest
	}
}

func (n *Node) remember() {
	n.hashes[n.doc.Applied] = n.doc.Hash()
	if len(n.hashes) > keptHashes {
		delete(n.hashes, slices.Min(mapKeys(n.hashes)))
	}
}

// snapshot writes the document as a blob and returns its ref; only the
// last two are kept.
func (n *Node) snapshot() consensus.SnapshotRef {
	body := n.doc.encode()
	d := sha256.Sum256(body)
	n.keepBlob(d, body)
	return consensus.SnapshotRef{Epoch: n.doc.Epoch, Index: n.doc.Applied, Digest: d}
}

// validSnapshot decodes a fetched body and checks it is the state ref
// names: its epoch and index, a valid configuration, and a lineage of
// earlier epochs only, in order.
func validSnapshot(body []byte, ref consensus.SnapshotRef) error {
	d, err := decodeDoc(body)
	if err != nil || d.Applied != ref.Index || d.Epoch != ref.Epoch {
		return errors.New("drill: snapshot does not match its ref")
	}
	if err := Validate(ref.Members); err != nil {
		return fmt.Errorf("drill: snapshot configuration: %w", err)
	}
	prev := consensus.Epoch{}
	for _, f := range d.Lineage {
		if !prev.Less(f.Epoch) && prev != (consensus.Epoch{}) || !f.Epoch.Less(d.Epoch) {
			return errors.New("drill: snapshot lineage out of order")
		}
		prev = f.Epoch
	}
	return nil
}

// Install makes a fetched snapshot the document; the plugin calls it
// only for a snapshot raft accepted. Fetch validated it.
func (n *Node) Install(ref consensus.SnapshotRef) error {
	body := n.staged[ref.Digest]
	if body == nil {
		body = n.blobs[ref.Digest]
	}
	if body == nil {
		return errors.New("drill: snapshot not staged")
	}
	d, err := decodeDoc(body)
	if err != nil {
		return err
	}
	n.pinned = ref.Digest
	n.keepBlob(ref.Digest, body)
	clear(n.staged)
	n.stageOrder = nil
	n.doc, n.joining = d, consensus.Epoch{}
	n.lastSnap = ref.Index
	n.installs++
	if d.Applied%hashEvery == 0 {
		n.remember()
	}
	return nil
}

var errUnreachable = errors.New("drill: peer unreachable")

func (n *Node) fetch(from uint64, digest [32]byte) ([]byte, error) {
	peer := n.peer(from)
	if peer == nil {
		return nil, errUnreachable
	}
	body, ok := peer.blobs[digest]
	if !ok || sha256.Sum256(body) != digest {
		return nil, errors.New("drill: blob missing")
	}
	return body, nil
}

func (n *Node) peer(id uint64) *Node {
	for _, p := range n.net.Reachable(n.ID) {
		if p.ID == id {
			return p
		}
	}
	return nil
}

func mapKeys[K comparable, V any](m map[K]V) []K {
	out := make([]K, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
