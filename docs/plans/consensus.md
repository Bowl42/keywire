# Plan: consensus groups in keywire

Status: draft, revised after the downstream review. No code yet.

**Fresh raft id per join — DONE in downstream #285** (`4ab2e524`,
`63901d2e`). Steps 1–4 port that design to keywire.

## Why

A downstream application has built a raft consensus group on top of
keywire, in its own tree: a write-ahead log, checkpoints, a kernel that
applies committed entries to a state machine, joint membership changes,
learners and witnesses, read-index reads and freshness stamps. Nothing in
it except the state machine and a few rules is about that application.
Every other application that wants a strongly consistent document across
its Nodes would build the same thing again, and the transport parts (who
may send raft messages, over which stream, within which bounds) are
keywire's to get right. keywire takes the mechanism; applications keep
their state machine and their policy.

## 1. What moves into keywire

A new Go module, `github.com/Bowl42/keywire/go/consensus`, separate from
the core so the core does not require etcd's raft (as `state/sqlitestore`
and `otel` are separate today).

| Part | Taken from the downstream code | Changes on the way |
|---|---|---|
| Raft node | etcd raft (`go.etcd.io/raft/v3`) wrapper: CheckQuorum, PreVote, ReadOnlySafe, StepDownOnRemoval; quiet ticks for relayed members; bounded read-index requests per leader | not pluggable: the plugin interface becomes internal, kept for tests |
| Message admission | a member speaks only for itself; leader-only messages from a voter of either half of the configuration, or from a leader a voter vouches for; learners never move the term; proposals and read requests carry no term; forwarded proposals carry normal entries only | identity comes from the Noise handshake and the roster, not from an application lookup |
| Storage | write-ahead log (salted frame headers, write ids, `recCommit` grouping, torn tail truncated, damage elsewhere is corruption), checkpoint through tmp, rename, directory sync; `fsys` abstraction for crash tests | magics and domain strings become keywire's own; each member carries its raft id and full NodeID in configuration, WAL metadata and snapshot refs; every record format carries a version, fixed once in step 1 |
| Membership | joint changes (`ConfChangeV2`), roles in the change context, learner added then promoted after catching up, staged witness, one change at a time, majority of reachable voters checked before a change, witness hands leadership to a caught-up voter | structural checks only in keywire; the application's rules through a hook (below) |
| Witness | a Node run as a witness refuses a configuration that gives it another role: at Form, Join, Start, a resumed join, after each committed batch, at install; a change may not turn a witness into another role | also at fetch; a Node is a witness by the replicated configuration or by its own configuration, never by what a peer says of itself |
| Kernel | apply loop with at-least-once delivery and skip-applied, waiters bounded and expired, snapshots content-addressed and fetched by digest, served only to members or the target of a pending change, Form, Join (with nonce), Start/Stop as a crash, fail-stop on a store error | bound to a `StateMachine` interface; proposals answered by proposal id, not by an application key |
| Group binding | a group directory records the Network it belongs to, last at Form and Join; a directory of another Network is no group | keywire records its own Network identity; no application string |
| Reads | linearizable read barrier (read index) checked against the epoch, leader readiness (an entry of its own term applied) | the application reads inside the barrier, excluded from apply |
| Freshness | stamps from read-index rounds, tied to an epoch, age as a lower bound, a clock that counts through sleep; a sole voter is always fresh, a diverged or failed group never | `Fresh(maxAge)` instead of a fixed hour |
| Divergence | state hashes every N indexes, gossiped and compared, a divergence kept across restarts | |
| Transport | per-peer bounded queue drained in batches, drops past its bound | an extension service of its own instead of an application query; snapshot bodies on a stream of their own |
| Epoch | configuration generation (N, Node) | Node is a `keywire.NodeID` |

Invariants carried over verbatim, each with its test first: no compaction
while joint; a snapshot never holds a joint configuration; a snapshot after
every configuration change; a demoted voter votes until the joint
configuration is left; install before the log records it; the applied
index clamped to the log; a configuration applied once; a leader followed
only on a voter's word.

Not moved, now or later, without a generic design of its own: forced
recovery, revocation of a member through the group, restriction gossip and
bootstrap. They come to keywire only as generic mechanisms, after this
plan's steps.

## 2. What the application keeps

- Its state machine (the registrar and its op ledger, result codes,
  revisions), implementing `consensus.StateMachine`.
- Its membership rules, through `GroupConfig.ValidateMembers`: the vote
  cap, one witness, no two voters without a witness. keywire calls the
  hook at Form, Join, every change and every fetched snapshot.
- Proposal encoding and idempotency: keywire hands each proposer the bytes
  `Apply` returned for its own entry. Answering every waiter of one op,
  and answering from the ledger before proposing, is the application's,
  under the lock order in section 3.
- Policy: recommending voters from uptime, warnings, when to form or join.
- Its UI and status rows (built from `Group.Status`).

The application's wiring is about the size of the current app-side glue:
build a `consensus.Service`, pass its `Extension()` to `keywire.New`, open
one `Group` with its directory, state machine and rules, and call
`Propose`, `Read`, `ChangeMembers`.

What the switch undoes downstream: the consensus query and its 16-slot
pool, the blob prefix, the query-slot cap (back from 240 to 256), the raised
`MaxQueryArgs` and the per-query `WithMaxPayload` bounds added for it; the
registrar collection is dropped with the old group directories. A revision
names its epoch, so the encoding of revisions handed to clients changes
with `Epoch.Node`; pre-release, this is accepted and noted.

## 3. API draft (Go)

```go
package consensus // github.com/Bowl42/keywire/go/consensus

const DefaultService = 17 // an extension service; the application may name another

type Role uint8
const (
	Voter Role = iota + 1
	Learner
	Witness       // votes and may lead; hands leadership to a caught-up voter
	StagedWitness // a witness catching up as a non-voter; set only by a change
)

type Member struct { ID uint64; Node keywire.NodeID; Role Role }
type Change struct { Member Member; Remove bool }
type Epoch  struct { N uint64; Node keywire.NodeID }

type Entry struct { Index, Term uint64; Data []byte } // Data nil: no application payload

type SnapshotRef struct {
	Epoch   Epoch
	Index   uint64
	Term    uint64
	Members []Member
	Digest  [32]byte
}

var ErrApplied = errors.New("consensus: entry applied, its result was not kept") // covered by a snapshot

// StateMachine is the application's replicated state. keywire calls it
// from one goroutine, never two methods at once. After Apply or Restore
// returns an error the instance is spent: the group stops, Start refuses,
// and only a Group opened again with a freshly loaded machine runs.
type StateMachine interface {
	// Applied is the epoch and index of the state as durably stored.
	Applied() (Epoch, uint64, error)
	// Apply applies ents in order, skipping none, and makes the state and
	// the new applied index durable together before it returns. Entries at
	// or below Applied are skipped by keywire, not by the machine. A batch
	// never crosses a multiple of Limits.HashEvery, so Hash after Apply is
	// the state at that index. results[i] is handed to the proposer of
	// ents[i] if it waits on this Node; it may be nil.
	Apply(ents []Entry) (results [][]byte, err error)
	// Snapshot encodes the state at Applied. Members may encode the same
	// state differently; a body is checked against its digest and the
	// state against Hash.
	Snapshot() ([]byte, error)
	// Check decodes body and reports whether it is the state ref names,
	// installing nothing. Restore installs it durably, with ref.Index.
	Check(ref SnapshotRef, body []byte) error
	Restore(ref SnapshotRef, body []byte) error
	// Reset drops the state durably and starts the empty state of epoch
	// (Form, Join, a new epoch's entries from index 1).
	Reset(epoch Epoch) error
	// Hash digests the state, not its index; equal on every member at the
	// same index.
	Hash() [32]byte
}

type Limits struct { // zero takes the default; negative is refused
	MaxEntry, MaxMessage, MaxSnapshot int   // 96 KiB, 1 MiB, 16 MiB
	QueuePerPeer, MaxReads, MaxPending int  // 256, 1024, 1024
	MaxReadContext int                      // 256
	SnapEvery, HashEvery uint64             // 10000, 64 entries
	SnapBytes int                           // 4 MiB
	WriteTimeout time.Duration              // a stalled stream is reset
}
// Derived, documented and tested: raft MaxSizePerMsg = MaxMessage/4,
// MaxInflight = QueuePerPeer/4, MaxUncommittedEntriesSize = 4 MiB; a batch
// at most MaxMessage + 64 KiB and QueuePerPeer messages. MaxEntry bounds the
// application's data; the proposal envelope (at most 64 bytes) comes on top.

type Timing struct { Tick time.Duration; Election, Heartbeat, Quiet int }
var LAN     = Timing{Tick: 200 * time.Millisecond, Election: 10, Heartbeat: 1}
var Relayed = Timing{Tick: 200 * time.Millisecond, Election: 20, Heartbeat: 3, Quiet: 10}

// Service carries every group of this device on one extension service.
func New(c ServiceConfig) (*Service, error) // Service byte, Limits, Clock
func (s *Service) Extension() keywire.Extension
func (s *Service) Attach(n *keywire.Network) error // after keywire.New

type GroupConfig struct {
	Name    string         // the application's group name; groups are told apart by it
	Dir     string         // log, checkpoints, snapshot blobs, hashes, Network binding
	Machine StateMachine
	// ValidateMembers holds a configuration to the application's rules,
	// after keywire's structural checks (distinct non-zero members, a
	// voter, at most one staged witness). Nil takes no further rule.
	ValidateMembers func([]Member) error
	Witness bool           // this Node is only ever a witness
	Timing  Timing         // default Relayed
}
// Open binds the directory to the attached Network: a directory recorded
// for another Network, or none, is no group, and its machine is Reset at
// the next Form or Join, whatever Applied says.
func (s *Service) Open(ctx context.Context, c GroupConfig) (*Group, error)

func (g *Group) Form(ctx context.Context, e Epoch, ms []Member) error
func (g *Group) Join(ctx context.Context, e Epoch, raftID uint64, ms []Member) error
func (g *Group) Start() error
func (g *Group) Stop()
// Propose waits for Apply's result for this proposal, or ErrApplied.
func (g *Group) Propose(ctx context.Context, data []byte) (Entry, []byte, error)
// Read waits for a read barrier, then calls fn with apply excluded, the
// epoch checked and the state applied at least to the barrier.
func (g *Group) Read(ctx context.Context, fn func(e Epoch, applied uint64) error) error
func (g *Group) ChangeMembers(cs ...Change) (*Changing, error)
func (g *Group) Transfer(to keywire.NodeID) error
func (g *Group) Status() Status        // epoch, term, leader, role, commit, applied, conf, joint, ready
func (g *Group) Members() []Member
func (g *Group) Fresh(maxAge time.Duration) bool
func (g *Group) StampAge() (time.Duration, bool)
func (g *Group) Diverged() bool
```

**Proposals.** keywire wraps each proposal in an envelope: a proposal id
(the proposing Node, a random run id, a sequence). Apply sees only the
application's data; keywire matches the result to the waiting proposer by
the id. If a snapshot install covers the entry, the proposer gets
`ErrApplied` at once and asks its own ledger. The envelope is part of the
wire and the spec.

**Lock order.** Apply, Restore and `Read`'s fn run on the group's goroutine,
never on the caller's, a sole voter included. An application must not
hold, while it calls Propose or Read, a lock that Apply or Restore takes.
An application that answers its own waiters by key does it from Apply or
Restore, after they are durable, and checks its ledger and registers a
waiter under the same lock Apply takes, released before Propose.

**Identity.** A `NodeID` identifies an owner. `Member.ID` identifies one
membership of that Node in the group. Form assigns each initial member a
random nonzero 64-bit raft id. Every new join, including a rejoin after
removal, requires a fresh raft id never used in that group. Resuming the
same join after a restart preserves its id. The replicated configuration
maps each raft id to a full NodeID and back. Reject zero ids, duplicate
raft ids and duplicate Nodes.

The joiner generates its id from a fresh join nonce and announces its
NodeID, epoch and raft id through the application's discovery mechanism.
`Join` requires that id and the leader's applied membership. For an add,
`ChangeMembers` requires the same id in `Change.Member.ID`. The leader
needs the announcement before it can propose the add. The application
can present Nodes to users and resolve the ids itself. Role changes and
removals must match the existing Node and raft id.

Once removed, the old id never votes again. A stale peer still counts only
the old id for that Node, so losing a data directory and rejoining cannot
produce two votes in one term under one id. A Node still listed in the
configuration that has lost its local state must stay silent until an
operator removes the old membership and arranges a fresh join. The new
membership starts with its own HardState. No tombstone migration is needed.

Resolve outbound `To` through the applied configuration. On every incoming
batch, check the Noise peer against the roster. Drop a raft message unless
`From` maps to that authenticated Node in the current configuration and
`To` equals the local raft id. Keep outgoing voters' bindings through the
joint phase. A revoked voter counts as down until a change removes it.

**Wire** (`spec/consensus.md`, written with the code): one extension stream
per peer and group, opened by the sender, carrying length-framed batches of
kernel messages (raft, status, stamp ask, stamp) in protobuf, the group name
in the stream's first message; raft messages are etcd's `raftpb.Message`
encoding, behind the epoch. `ConfChangeV2.Context` carries each change's
raft id, full NodeID and role. Check the id against the corresponding raft
change. A snapshot body is fetched on a stream of its own by digest,
bounded by `MaxSnapshot`. Everything is checked strictly: unknown kinds,
oversized batches, non-canonical frames close the stream. A write blocked
past `WriteTimeout` resets the stream and drops its batch; raft resends.

Go only. TypeScript does not take part in a group, as it serves no owned
collection today; a browser reads through its Node.

## 4. Steps

Each step is a keywire PR to `main`, tests through `pl test`, no release
until the last.

1. **Spec and storage.** `spec/consensus.md`; the module; the write-ahead
   log, checkpoints and `fsys`, with their crash, torn-tail, hole and
   corruption tests ported first. Version every record. Test that WAL
   metadata, change replay and `SnapshotRef.Members` preserve the same
   raft id to NodeID mapping across compaction and restart.
2. **Raft node.** The etcd wrapper: admission rules, configuration changes
   and roles, the joint invariants of section 1, read-index bound, quiet
   ticks, snapshot-ref matching. Its unit tests (vote, demote, rejoin
   vote, compact delivered, install crash, timing) ported. Test a stale
   voter across removal, data loss and rejoin in the same term.
3. **Kernel.** `Group` against `StateMachine`: apply loop cut at hash
   points, proposal envelope and waiters, `ErrApplied`, snapshots, Form,
   Join, Network binding, changes, the witness checks, hand-over, stamps,
   hashes, fail-stop. Test missing and mismatched ids, a resumed join and
   refusal to vote after state loss. Rewrite the downstream harness and
   drill scenarios against a key-value test machine. Add a `StateMachine`
   conformance suite (as `state/storetest`) so applications can check
   their machine.
4. **Transport.** The extension service, per-peer queues, write timeout,
   snapshot stream, roster checks. A core change first: an extension may
   reserve part of `Limits.ExtensionStreams` (today one budget shared by
   every extension on a connection), so application streams cannot starve
   the group. Multi-Node tests over real in-process Networks, direct,
   relayed and forwarded, and a revocation in the middle of a stream.
   Test delayed messages bearing the old id in either `From` or `To`.
5. **Release** keywire 0.10.0 (by the maintainer).
6. **Downstream switch,** one PR: the registrar machine implements
   `StateMachine` and its rules become `ValidateMembers`; the in-tree
   consensus, raft, group and groupnet packages are deleted, with the
   query changes listed in section 2 undone. Group directories and the
   registrar collection from before are dropped; nothing is migrated
   (pre-release). The downstream end-to-end tests are the acceptance gate.

## 5. Relation to the downstream PR

Recommendation, agreed in review: **merge it first, then migrate**, under a
freeze, on two conditions.

- It is reviewed and green on every commit, and it wires no bootstrap or
  Form: no Node forms a group in use, so step 6 drops nothing real.
- The part that stays downstream (the registrar machine and its ledger)
  has to merge anyway; merged first, step 6 is a plain change of kernel.
- A large PR left open through steps 1 to 5 costs rebases, and the
  reference the port is checked against would drift.

Conditions:

1. **The two open witness defects are fixed before it merges** (replacing
   a witness stalls; an existing witness is unprotected). Its tests are
   the acceptance set for the port; a defect in them would be accepted
   into keywire. The fixes do not lean further on a witness's word about
   itself (section 3, identity).
2. **No user entry to bootstrap, Form or Join during the freeze**, so that
   dropping old directories at step 6 drops no real control document.

The freeze: once it merges, consensus mechanism changes stop downstream.
Its non-blocking review follow-ups (witness role checked at fetch, waiters
answered after a snapshot install, limits derived from encoded size, join
members from the leader's applied configuration) are done in keywire, in
steps 2 and 3. The deferred items (forced recovery, revocation, the second
group) are designed in keywire. Downstream takes only bug fixes until step
6.

Alternatives, if the downstream would rather not carry code bound for
deletion and the etcd dependency: merge only the registrar machine and
keep the rest on its branch as the reference; or hold the PR and switch at
step 6 directly. The plan is the same.

## 6. Risks

- **Porting breaks a subtle invariant** (those listed in section 1). Port
  the tests before the code; run the downstream drills against the
  keywire build before step 6.
- **`StateMachine` misused.** Apply must make state and index durable
  together and be deterministic; Hash must cover the state and nothing
  else; a spent instance must not be reused. The conformance suite checks
  what it can; the docs say the rest.
- **Deadlock across the boundary.** The lock order of section 3 is the
  contract; the conformance suite includes an application that answers
  waiters by key.
- **Formats fixed at 0.10.** Log, meta and snapshot-ref formats change
  only with a migration after release; step 1 settles them, versioned.
- **Wire tied to etcd's encoding.** `raftpb` becomes part of the spec; the
  etcd version is pinned in the module and bumped only with interop tests
  between versions.
- **Go only.** A second implementation would be a large one; the spec still
  describes the wire fully, so one is possible.
- **Transport interaction.** Raft traffic leaves the application's query
  path, whose per-batch round trip gave back-pressure, for long-lived
  streams sharing a connection's flow control. Reserved extension streams,
  the write timeout and bounded queues replace it; the relayed timing is
  kept as a preset and confirmed over relayed and forwarded paths before
  it is fixed.
- **Revocation.** keywire already fails every stream of a revoked
  device's connection, open ones included, before the roster change
  returns; the per-batch roster check stays as a second guard, and a
  revoked voter only counts as down. Tested mid-stream, so a change in
  core revocation cannot open the gap.
- **Raft id reuse.** Configuration checks catch live collisions. Fresh
  random 64-bit ids make collisions with retired ids unlikely. The spec
  must distinguish that probability from a guarantee of lifetime uniqueness.
- **Inherited limits** stay documented: WAL damage confined to the tail is
  taken as a torn write; a Node asleep while every voter is replaced needs
  recovery that does not exist yet.
- **Scope.** Forced recovery and revocation are where application policy
  leaks in most easily; they come to keywire only as generic mechanisms.
