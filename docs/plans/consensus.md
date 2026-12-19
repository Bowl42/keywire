# Plan: consensus groups in keywire

Status: draft for review. No code yet.

## Why

A downstream application has built a raft consensus group on top of
keywire, in its own tree: a write-ahead log, checkpoints, a kernel that
applies committed entries to a state machine, joint membership changes,
learners and witnesses, read-index reads and freshness stamps. Nothing in
it except the state machine is about that application. Every other
application that wants a strongly consistent document across its Nodes
would build the same thing again, and the transport parts (who may send
raft messages, over which stream, within which bounds) are keywire's to
get right. keywire takes the mechanism; applications keep their state
machine and their policy.

## 1. What moves into keywire

A new Go module, `github.com/Bowl42/keywire/go/consensus`, separate from
the core so the core does not require etcd's raft (as `state/sqlitestore`
and `otel` are separate today).

| Part | Taken from the downstream code | Changes on the way |
|---|---|---|
| Raft node | etcd raft (`go.etcd.io/raft/v3`) wrapper: CheckQuorum, PreVote, ReadOnlySafe, StepDownOnRemoval; quiet ticks for relayed members; bounded read-index requests per leader | not pluggable: the plugin interface becomes internal, kept for tests |
| Message admission | a member speaks only for itself; leader-only messages from a voter of either half of the configuration, or from a leader a voter vouches for; learners never move the term; proposals and read requests carry no term; forwarded proposals carry normal entries only | identity comes from the Noise handshake and the roster, not from an application lookup |
| Storage | write-ahead log (salted frame headers, write ids, `recCommit` grouping, torn tail truncated, damage elsewhere is corruption), checkpoint through tmp, rename, directory sync; `fsys` abstraction for crash tests | file magics and domain strings become keywire's own; limits become `Limits` fields |
| Membership | joint changes (`ConfChangeV2`), learner added then promoted after catching up, roles in the replicated configuration, staged witness, one change at a time, majority of reachable voters checked before a change, witness hands leadership to a caught-up voter | the policy of how many witnesses, and which Nodes to pick, stays out |
| Kernel | apply loop with at-least-once delivery and skip-applied, waiters bounded and expired, snapshots content-addressed and fetched by digest, served only to members or the target of a pending change, Form, Join (with nonce), Start/Stop as a crash | bound to a `StateMachine` interface instead of one application's machine |
| Reads | linearizable read barrier (read index), leader readiness (an entry of its own term applied) | returns an index; the application reads its own state at it |
| Freshness | stamps from read-index rounds, tied to an epoch, age as a lower bound, a clock that counts through sleep | `Fresh(maxAge)` instead of a fixed hour |
| Divergence | state hashes every N indexes, gossiped and compared, a divergence kept across restarts | |
| Transport | per-peer bounded queue drained in batches, drops past its bound | an extension service of its own instead of an application query; snapshot bodies on a stream of their own |
| Epoch | configuration generation (N, Node) | Node is a `keywire.NodeID` |

Not moved, now or later, without a generic design of its own: forced
recovery, revocation of a member through the group, restriction gossip and
bootstrap. They come to keywire only as generic mechanisms, after this
plan's steps.

## 2. What the application keeps

- Its state machine (the registrar and its op ledger, result codes,
  revisions), implementing `consensus.StateMachine`.
- Proposal encoding and idempotency: keywire orders opaque entries and
  hands each proposer the bytes `Apply` returned for its entry.
- Policy: recommending voters from uptime, the one-witness rule, what a
  two-Node group without a witness warns about, when to form or join.
- Its UI and status rows (built from `Group.Status`).
- Its admission pools for its own queries. The consensus query, its
  16-slot pool and the cap on query slots go away with the transport.

The application's wiring is about the size of the current app-side glue:
build a `consensus.Service`, pass its `Extension()` to `keywire.New`, open
one `Group` with its directory and state machine, and call `Propose`,
`ReadIndex`, `ChangeMembers`.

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

type Member struct { Node keywire.NodeID; Role Role }
type Epoch  struct { N uint64; Node keywire.NodeID }

type Entry struct { Index, Term uint64; Data []byte } // Data nil: no application payload

type SnapshotRef struct {
	Epoch   Epoch
	Index   uint64
	Term    uint64
	Members []Member
	Digest  [32]byte
}

// StateMachine is the application's replicated state.
type StateMachine interface {
	// Applied is the epoch and index of the state as durably stored.
	Applied() (Epoch, uint64, error)
	// Apply applies ents in order, skipping none, and makes the state and
	// the new applied index durable together before it returns. Entries at
	// or below Applied may be delivered again after a restart and are
	// skipped by keywire, not by the machine. results[i] is handed to the
	// proposer of ents[i] on this Node; it may be nil.
	Apply(ents []Entry) (results [][]byte, err error)
	// Snapshot encodes the state at Applied, the same bytes on every member.
	Snapshot() ([]byte, error)
	// Check decodes body and reports whether it is the state ref names,
	// installing nothing. Restore installs it durably, with ref.Index.
	Check(ref SnapshotRef, body []byte) error
	Restore(ref SnapshotRef, body []byte) error
	// Reset drops the state durably (Form, Join).
	Reset() error
	// Hash digests the state; equal on every member at the same index.
	Hash() [32]byte
}

type Limits struct { // zero takes the default; negative is refused
	MaxEntry, MaxMessage, MaxSnapshot int   // 96 KiB, 1 MiB, 16 MiB
	QueuePerPeer, MaxReads, MaxPending int  // 256, 1024, 1024
	SnapEvery uint64; SnapBytes int         // 10000 entries, 4 MiB
}

type Timing struct { Tick time.Duration; Election, Heartbeat, Quiet int }
var LAN     = Timing{Tick: 200 * time.Millisecond, Election: 10, Heartbeat: 1}
var Relayed = Timing{Tick: 200 * time.Millisecond, Election: 20, Heartbeat: 3, Quiet: 10}

// Service carries every group of this device on one extension service.
func New(c ServiceConfig) (*Service, error) // Service byte, Limits, Clock
func (s *Service) Extension() keywire.Extension
func (s *Service) Attach(n *keywire.Network) error // after keywire.New

type GroupConfig struct {
	Name    string         // the application's group name; groups are told apart by it
	Dir     string         // log, checkpoints, snapshot blobs, hashes
	Machine StateMachine
	Witness bool           // this Node is only ever a witness
	Timing  Timing         // default Relayed
}
func (s *Service) Open(ctx context.Context, c GroupConfig) (*Group, error)

func (g *Group) Form(ctx context.Context, e Epoch, ms []Member) error
func (g *Group) Join(ctx context.Context, e Epoch, ms []Member) error
func (g *Group) Start() error
func (g *Group) Stop()
func (g *Group) Propose(ctx context.Context, data []byte) (Entry, []byte, error) // waits for Apply's result
func (g *Group) ReadIndex(ctx context.Context) (uint64, error)                    // applied up to it on return
func (g *Group) ChangeMembers(cs ...Change) (*Changing, error)
func (g *Group) Transfer(to keywire.NodeID) error
func (g *Group) Status() Status        // epoch, term, leader, role, commit, applied, conf, joint, ready
func (g *Group) Members() []Member
func (g *Group) Fresh(maxAge time.Duration) bool
func (g *Group) StampAge() (time.Duration, bool)
func (g *Group) Diverged() bool
```

Members are Nodes (owners): only they have a `NodeID`. The raft id is the
first 64 bits of the NodeID; a configuration naming two Nodes with the same
raft id, or the zero id, is refused. Messages are taken only on connections
whose peer the roster admits as that Node, at the time of each batch.

Wire (`spec/consensus.md`, written with the code): one extension stream per
peer and group, opened by the sender, carrying length-framed batches of
kernel messages (raft, status, stamp ask, stamp) in protobuf, the group name
in the stream's first message; raft messages are etcd's `raftpb.Message`
encoding, behind the epoch. A snapshot body is fetched on a stream of its
own by digest, bounded by `MaxSnapshot`. Everything is checked strictly:
unknown kinds, oversized batches, non-canonical frames close the stream.
The application's JSON status and stamp messages are replaced.

Go only. TypeScript does not take part in a group, as it serves no owned
collection today; a browser reads through its Node.

## 4. Steps

Each step is a keywire PR to `main`, tests through `pl test`, no release
until the last.

1. **Spec and storage.** `spec/consensus.md`; the module; the write-ahead
   log, checkpoints and `fsys`, with their crash, torn-tail, hole and
   corruption tests ported first.
2. **Raft node.** The etcd wrapper: admission rules, configuration changes
   and roles, read-index bound, quiet ticks, snapshot-ref matching. Its
   unit tests (vote, demote, rejoin vote, compact delivered, install crash,
   timing) ported.
3. **Kernel.** `Group` against `StateMachine`: apply loop, waiters,
   snapshots, Form, Join, changes, witness hand-over, stamps, hashes. A
   key-value test machine; the downstream harness and drill scenarios
   rewritten against it, plus a `StateMachine` conformance suite (as
   `state/storetest`) so applications can check their machine.
4. **Transport.** The extension service, per-peer queues, snapshot stream,
   roster checks; multi-Node tests over real in-process Networks, direct
   and relayed.
5. **Release** keywire 0.10.0 (by the maintainer).
6. **Downstream switch,** one PR: the registrar machine implements
   `StateMachine`; the in-tree consensus, raft, group and groupnet packages,
   the consensus query and blob prefix, and their pool are deleted. Group
   directories from before are discarded; nothing is migrated (pre-release).
   The downstream end-to-end tests are the acceptance gate.

## 5. Relation to the downstream PR

Recommendation: **merge it first, then migrate**, under a freeze.

- It is reviewed, green on every commit, and pre-release: nothing stored
  needs migrating later, so merging costs only code that step 6 deletes.
- It is the reference the port is checked against: its tests are the
  acceptance set, and its behaviour on real Nodes shows where the port
  differs.
- Rewriting it onto keywire now would block the application for steps 1
  to 5 and mix a redesign into a reviewed change.

The freeze: once it merges, consensus mechanism changes stop downstream.
Its non-blocking review follow-ups (witness role checked at fetch, waiters
answered after a snapshot install, limits derived from encoded size, join
members from the leader's applied configuration) are done in keywire, in
steps 2 and 3. The deferred items (forced recovery, revocation, the second
group) are designed in keywire. Downstream takes only bug fixes until step
6.

If the downstream would rather not carry the code at all, the alternative
is to hold the PR and switch at step 6 directly; the plan is the same.

## 6. Risks

- **Porting breaks a subtle invariant** (install before the log records it,
  the applied index clamped to the log, a configuration applied once, a
  leader followed only on a voter's word). Port the tests before the code;
  run the downstream drills against the keywire build before step 6.
- **`StateMachine` misused.** Apply must make state and index durable
  together and be deterministic; Snapshot must be canonical. The
  conformance suite checks what it can; the docs say the rest.
- **Wire tied to etcd's encoding.** `raftpb` becomes part of the spec; the
  etcd version is pinned in the module and bumped only with interop tests
  between versions.
- **Go only.** A second implementation would be a large one; the spec still
  describes the wire fully, so one is possible.
- **Transport interaction.** Raft traffic now shares a connection's
  extension stream limit and flow control with the application. One stream
  per peer and group, plus a bounded snapshot stream, keeps it within
  `Limits.ExtensionStreams`; the relayed timing is kept as a preset and
  tested over a relay.
- **64-bit raft ids** from 128-bit NodeIDs can collide; a colliding
  configuration is refused, so a Network meets it as an error, never as two
  Nodes sharing a vote.
- **Inherited limits** stay documented: WAL damage confined to the tail is
  taken as a torn write; a Node asleep while every voter is replaced needs
  recovery that does not exist yet.
- **Scope.** Forced recovery and revocation are where application policy
  leaks in most easily; they come to keywire only as generic mechanisms.
