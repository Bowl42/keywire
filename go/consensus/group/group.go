// Package group drives a consensus plugin and a durable application state machine.
package group

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

// Tick is the kernel's period: the consensus plugin counts in it.
const Tick = 200 * time.Millisecond

// Kernel periods, in ticks.
const (
	gossipEvery = 5 // 1 s
	// writeWait is how long a write waits for its entry to apply.
	writeWait = 30 * time.Second
	// maxPending bounds the writes and reads waiting on this Node.
	maxPending = 1024
)

// Transport carries kernel messages between members of the group. Send
// never blocks: past its bound per peer it drops, and raft sends again.
type Transport interface {
	Send(to uint64, msg []byte)
	// Fetch gets a snapshot blob from a member by its digest.
	Fetch(ctx context.Context, from uint64, digest [32]byte) ([]byte, error)
}

// Clock counts while the machine sleeps.
type Clock interface {
	Now() time.Duration
}

// Config is what a Node's group needs.
type Config struct {
	Self uint64
	// Network is the Network the group is of: a group this Node holds
	// for another is none of this one's.
	Network string
	// Witness is a Node run as a witness: it is a member only as one.
	Witness   bool
	Dir       string
	Store     Store
	Transport Transport
	Clock     Clock
	// Plugin makes the consensus plugin for a host.
	Plugin func(consensus.Host) consensus.Plugin
	// Go runs background work (a snapshot download); its result is taken
	// on the next Tick.
	Go func(func())
	// SnapEvery is how many applied entries, and SnapBytes how many
	// bytes of them, make the kernel take a snapshot and let the plugin
	// compact its log.
	SnapEvery uint64
	SnapBytes int
}

var (
	// ErrNotMember is a Node that holds no configuration yet.
	ErrNotMember = errors.New("group: this Node is not a member of a group")
	// ErrStopped is a Node whose store or log failed: it does nothing
	// until it is restarted.
	ErrStopped = errors.New("group: stopped after a failure of its store")
)

// Node is one member's kernel.
type Node struct {
	cfg  Config
	mu   sync.Mutex
	cons consensus.Plugin
	m    Machine
	// join is a join whose snapshot has not arrived.
	join              *joinState
	syncMembershipDir func(string) error

	status    consensus.Status
	readyTerm uint64
	ticks     int
	failed    error

	pending map[string][]*Pending
	reads   map[string]*read
	// heard is when each member was last heard from.
	heard map[uint64]time.Duration
	// witnesses are the Nodes heard to run as witnesses; like heard, it
	// holds only Nodes the transport delivers from.
	witnesses map[uint64]bool
	// leaders are the leaders the Nodes heard from last said they follow.
	leaders map[uint64]said
	readSeq uint64
	// incarnation tells this run's read contexts from those of a run
	// before a restart, whose answers may still be on their way.
	incarnation string

	snaps     *snapshots
	lastSnap  uint64
	snapBytes int
	snapConf  string

	hashes   map[uint64][32]byte
	diverged bool
	// hashesDirty are hashes or a divergence not yet saved.
	hashesDirty bool

	// change is the membership change under way on this leader.
	change *Changing

	// stamp is the freshest proof this Node holds that its state was
	// committed lately; stampAsk is its own round's read, sent at
	// stampSent.
	stamp     stamp
	hasStamp  bool
	stampSeq  uint64
	stampAsk  string
	stampSent time.Duration
}

// New loads the Node's applied state; it starts nothing.
func New(ctx context.Context, cfg Config) (*Node, error) {
	if cfg.SnapEvery == 0 {
		cfg.SnapEvery = 10000
	}
	if cfg.SnapBytes == 0 {
		cfg.SnapBytes = 4 << 20
	}
	if cfg.Go == nil {
		cfg.Go = func(f func()) { go f() }
	}
	snaps, err := openSnapshots(cfg.Dir)
	if err != nil {
		return nil, err
	}
	n := &Node{cfg: cfg, syncMembershipDir: syncDir, snaps: snaps, hashes: map[uint64][32]byte{}}
	n.volatile()
	m, err := cfg.Store.Load(ctx)
	if err != nil {
		return nil, err
	}
	mine, err := n.ofNetwork()
	if err != nil {
		return nil, err
	}
	if !mine {
		return n, nil
	}
	if m != nil {
		n.m, n.lastSnap = m, m.Applied()
	}
	if err := n.loadHashes(); err != nil {
		return nil, err
	}
	if n.m != nil {
		if _, saved := n.hashes[n.m.Applied()]; saved {
			// The state loaded is hashed again: the saved hash is of the
			// state as it was, not as the store holds it now.
			n.hashes[n.m.Applied()] = n.m.Hash()
		}
	}
	if err := n.loadJoin(); err != nil {
		return nil, err
	}
	return n, nil
}

// volatile resets what a restart loses; waiting callers are answered.
func (n *Node) volatile() {
	for _, ws := range n.pending {
		for _, w := range ws {
			w.finish(Result{}, ErrExpired)
		}
	}
	for _, r := range n.reads {
		r.finish(nil, ErrExpired)
	}
	n.pending, n.reads, n.heard, n.witnesses = map[string][]*Pending{}, map[string]*read{}, map[uint64]time.Duration{}, map[uint64]bool{}
	n.leaders = map[uint64]said{}
	if n.change != nil {
		n.change.finish(ErrExpired)
		n.change = nil
	}
	n.status, n.readyTerm = consensus.Status{}, 0
	n.stamp, n.hasStamp, n.stampAsk = stamp{}, false, ""
	n.incarnation = newIncarnation()
	n.cons = n.cfg.Plugin(host{n})
}

// Form replaces local state with the first configuration of a group.
// Each member must supply the ID returned by FormRaftID. Form consumes
// this node's ID before formatting its log, even if a later step fails.
func (n *Node) Form(ctx context.Context, epoch consensus.Epoch, members []consensus.Member) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := Validate(members); err != nil {
		return err
	}
	if err := asked(members); err != nil {
		return err
	}
	if err := n.asWitness(members, false); err != nil {
		return err
	}
	i := slices.IndexFunc(members, func(m consensus.Member) bool { return m.ID == n.cfg.Self })
	if i < 0 {
		return ErrNotInConfiguration
	}
	if err := n.takeFormRaftID(members[i]); err != nil {
		return err
	}
	// Each step leaves a Node that is no member and forms again: the
	// machine it held is dropped first, any pending join retired before
	// the log is formatted, the new machine stored after it, and the
	// Network recorded last, so a machine of another Network, one whose
	// log names no members, or a join whose log was replaced is never
	// resumed.
	n.cons.Stop()
	n.volatile()
	n.m = nil
	if err := n.cfg.Store.Drop(ctx); err != nil {
		return err
	}
	if err := n.joined(); err != nil {
		return err
	}
	if err := n.forgetHashes(); err != nil {
		return err
	}
	n.m = n.cfg.Store.New(epoch)
	ref, err := n.snapshot()
	if err == nil {
		err = n.cons.Start(consensus.Start{Dir: n.cfg.Dir, Epoch: epoch, Self: n.cfg.Self, Members: members, Snapshot: ref, Force: true})
	}
	if err != nil {
		n.m = nil
		return err
	}
	n.snaps.named(ref.Digest)
	if err = n.cfg.Store.Save(ctx, n.m); err == nil {
		err = n.recordNetwork()
	}
	if err != nil {
		n.fail(err)
		n.m = nil
	}
	return err
}

// Start resumes from the plugin's log and the applied state, or the join
// still waiting for its snapshot.
func (n *Node) Start() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.failed = nil
	if n.m == nil && n.join != nil {
		return n.resumeJoin()
	}
	if n.m == nil {
		return ErrNotMember
	}
	if err := n.cons.Start(consensus.Start{Dir: n.cfg.Dir, Epoch: n.m.Epoch(), Self: n.cfg.Self, Applied: n.m.Applied()}); err != nil {
		return err
	}
	if err := n.asWitness(n.cons.Members(), true); err != nil {
		n.cons.Stop()
		return err
	}
	return nil
}

// Stop drops what is not persisted, as a crash does.
func (n *Node) Stop() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.cons.Stop()
	n.volatile()
}

// fail stops the Node after its store failed: the machine in memory may
// be ahead of what was written, so it acts on nothing until restarted.
func (n *Node) fail(err error) {
	n.failed = err
	n.cons.Stop()
	n.volatile()
}

// Run ticks until ctx ends.
func (n *Node) Run(ctx context.Context) {
	t := time.NewTicker(Tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n.Tick()
		}
	}
}

// Tick advances the plugin by one tick and runs the kernel's periodic
// work.
func (n *Node) Tick() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.ticks++
	n.snaps.arrived()
	n.snaps.settle(n.cons.Snapshot().Digest)
	n.cons.Tick()
	n.stampRound()
	if n.ticks%gossipEvery == 0 {
		n.gossip()
		n.askStamp()
		n.advanceChange()
		n.witnessHandOver()
	}
	n.expire()
}

// Recv handles a message from another member.
func (n *Node) Recv(from uint64, msg []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.recv(from, msg)
}

// Status reports the plugin's current state, including this membership's raft ID.
func (n *Node) Status() consensus.Status {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.cons.Status()
}

// Applied is the index this Node's machine has reached.
func (n *Node) Applied() uint64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.m == nil {
		return 0
	}
	return n.m.Applied()
}

// Ready reports whether this Node leads and has applied an entry of its
// own term: only then does it serve reads or act on pending work, so it
// never acts on a state older than what was committed.
func (n *Node) Ready() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.ready()
}

func (n *Node) ready() bool {
	s := n.cons.Status()
	return s.Leads && n.readyTerm == s.Term
}

// Members is the configuration this Node last applied.
func (n *Node) Members() []consensus.Member {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.cons.Members()
}

// Transfer moves leadership to another voter: a planned move.
func (n *Node) Transfer(to uint64) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.cons.Transfer(to)
}

// Diverged reports a state hash that differed from a peer's at the same
// index. A diverged node fails the freshness check.
func (n *Node) Diverged() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.diverged
}

// Member reports whether this Node holds a configuration of a group.
func (n *Node) Member() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.m != nil
}

// Stopped reports a Node whose store or log failed.
func (n *Node) Stopped() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.failed != nil
}

// ID is this Node's id in the group.
func (n *Node) ID() uint64 { return n.cfg.Self }
