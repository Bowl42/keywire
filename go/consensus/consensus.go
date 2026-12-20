// Package consensus is the boundary between the kernel and a consensus
// plugin: the plugin orders opaque entries and chooses a leader, the
// kernel validates and applies what was committed.
package consensus

import (
	"crypto/sha256"
	"errors"
)

// Role is a member's place in the group.
type Role int

const (
	Voter Role = iota + 1
	Learner
	// Witness votes and may lead but runs no plugin but consensus.
	Witness
	// StagedWitness is a witness catching up before it votes: raft holds
	// it as a learner, and it becomes only a Witness.
	StagedWitness
)

func (r Role) String() string {
	switch r {
	case Voter:
		return "voter"
	case Learner:
		return "learner"
	case Witness:
		return "witness"
	case StagedWitness:
		return "staged witness"
	}
	return "unknown"
}

// Votes reports whether the role counts toward a majority.
func (r Role) Votes() bool { return r == Voter || r == Witness }

// Member is one Node of the group.
type Member struct {
	ID uint64
	// Raft identifies this membership in the log. Each formation or join
	// draws a fresh ID so earlier votes and messages cannot count toward
	// a later membership of the same Node.
	Raft uint64
	Role Role
}

// Epoch orders configurations across forced recoveries and switches:
// compared by N, then by the Node that created it.
type Epoch struct {
	N    uint64
	Node uint64
}

// Less orders epochs totally.
func (e Epoch) Less(o Epoch) bool {
	if e.N != o.N {
		return e.N < o.N
	}
	return e.Node < o.Node
}

// SnapshotRef names a kernel snapshot. Only this travels in consensus
// messages; the body moves as a content-addressed blob.
type SnapshotRef struct {
	Epoch   Epoch
	Index   uint64
	Term    uint64
	Members []Member
	Digest  [sha256.Size]byte
}

// Entry is one log entry as the plugin holds it.
type Entry struct {
	Index uint64
	Term  uint64
	Data  []byte
}

// Status is what the plugin publishes for the Node's row.
type Status struct {
	Epoch Epoch
	// Raft is this member's id in the consensus log.
	Raft   uint64
	Term   uint64
	Leader uint64
	// LeaderRaft is the leader's id in the consensus log.
	LeaderRaft uint64
	Role       Role
	Leads      bool
	Commit     uint64
	// Conf is the index of the configuration applied; Joint says raft
	// has not left it yet, so a change in it has not happened.
	Conf  uint64
	Joint bool
}

// Start configures a plugin instance. With Force the plugin discards any
// log it holds and starts a new configuration from Snapshot with exactly
// Members.
type Start struct {
	Group string
	Epoch Epoch
	Self  uint64
	// Dir is the plugin's own storage, where it keeps its log.
	Dir      string
	Members  []Member
	Applied  uint64
	Snapshot SnapshotRef
	Force    bool
	// Join, when not zero, names the join the log is for: Force formats
	// the log for it, and a log formatted for another join is formatted
	// again. None is ErrLostState, as for any member: the join's raft id
	// may have voted with the log lost.
	Join uint64
}

// Proposed is where the leader appended an entry.
type Proposed struct {
	Index uint64
	Term  uint64
}

// Change is one membership change: adding a member, removing one, or
// promoting or demoting one by giving it another role.
type Change struct {
	Node uint64
	// Raft is, for a Node joining, the id its join drew, which the
	// change records; a member keeps its own, but one that votes for
	// nothing may be given the id a later join of its Node drew.
	Raft uint64
	Role Role
	// Remove takes Node out of the group; Role is ignored.
	Remove bool
}

// Errors a plugin returns to the kernel.
var (
	ErrNotLeader = errors.New("not_leader")
	ErrNoQuorum  = errors.New("no_quorum")
	ErrStopped   = errors.New("consensus stopped")
	ErrBusy      = errors.New("membership change in progress")
	// ErrRaftIDBound is a change giving a Node a raft id the
	// configuration binds to another, or a voter a raft id other than
	// its own.
	ErrRaftIDBound = errors.New("consensus: the raft id is another Node's, or the Node votes under another")
	// ErrLostState is a member that lost the log it voted with: it votes
	// no more, and is to be removed by a person.
	ErrLostState = errors.New("member_lost_its_state")
)

// Plugin is the kernel's view of consensus/1. Calls are made from one
// goroutine; the plugin calls Host back synchronously from Tick, Recv and
// Propose.
type Plugin interface {
	Start(Start) error
	Stop()
	Tick()
	Recv(from uint64, msg []byte)
	// Propose hands an entry to the group. On the leader it answers
	// where the entry was appended; a follower forwards it to the leader
	// and answers the zero Proposed. The result arrives as a committed
	// entry; a proposal that is never committed has none.
	Propose(entry []byte) (Proposed, error)
	// ReadIndex asks for a point confirmed by a majority; the answer comes
	// through Host.ReadIndex with the same ctx, of at most MaxReadContext
	// bytes and not one still unanswered.
	ReadIndex(ctx []byte) error
	// Change proposes one configuration change made of cs: a joint one
	// when more than one voter changes, so no configuration between the
	// two is ever used. ErrBusy while an earlier change has not applied.
	Change(cs []Change) error
	Transfer(to uint64) error
	// Compact tells the plugin a kernel snapshot at ref is durable.
	Compact(ref SnapshotRef) error
	// Tail returns the entries held beyond from, committed or not.
	Tail(from uint64, limit int) (entries []Entry, next uint64)
	Status() Status
	// Members is the configuration the plugin last applied.
	Members() []Member
	// Snapshot is the snapshot the plugin's log starts from, as its log
	// holds it.
	Snapshot() SnapshotRef
	// Progress reports, on a leader, the index each member has matched.
	Progress() map[uint64]uint64
}

// Host is what the kernel offers a consensus plugin.
type Host interface {
	Send(to uint64, msg []byte)
	// Committed delivers entries in order, at least once.
	Committed(entries []Entry)
	// Fetch stages the snapshot ref names from Node from: it checks the
	// digest, decodes the body and checks it is the state ref names (its
	// epoch and index) in a valid configuration, installing nothing; the
	// plugin checks the members and their roles against raft's own. The
	// plugin steps the snapshot message only after it returns nil, so a
	// snapshot that fails here, or that the plugin then refuses, leaves
	// no trace. Staging never evicts the blob of the plugin's own stored
	// snapshot.
	Fetch(from uint64, ref SnapshotRef) error
	// Install makes a fetched snapshot the applied state and sets the
	// applied index to ref.Index in one transaction, then returns. The
	// plugin calls it only for a snapshot it accepted, before any entry
	// after it, and acknowledges the snapshot only after. With a write-ahead log the plugin persists the raft
	// snapshot and its hard state before calling Install, or clamps the
	// applied index it is started with to its log; otherwise a crash
	// between the two starts raft past its commit.
	Install(ref SnapshotRef) error
	ReadIndex(ctx []byte, index uint64)
	Status(Status)
	// Leads reports whether a member of this Node's configuration, other
	// than id, says id leads at term or a later one, under raft id raft.
	// Term orders messages; it makes no one a member: a leader this Node
	// does not know as a voter is heard only on a member's word.
	Leads(id, raft, term uint64) bool
	// Failed reports that the plugin stopped because its log could not
	// be written or a snapshot it accepted could not be installed: the
	// kernel stops with it, answers nothing, and reports it.
	Failed(err error)
}

// Limits on messages between members.
const (
	QueuePerPeer   = 256
	MaxMessageSize = 1 << 20
	// MaxEntrySize bounds a log entry: a document entry of 64 KiB as the
	// kernel encodes it, with its op and principal.
	MaxEntrySize = 96 << 10
	// MaxReadContext bounds a read-index request's context.
	MaxReadContext = 256
)
