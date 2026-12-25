# State

<!-- Source: go/state, go/internal/statepb, go/internal/statewire,
go/internal/stateshared, ts/packages/keywire/src/state, proto/keywire/state/v1/state.proto -->

**State** replicates application data between a Network's devices: rows
grouped in **collections**, append-only **logs** and **feeds**,
**commands**, **queries**, **blobs** and **channels**. It is an **extension** (mux.md): optional,
carried only by applications that import it (`go/state` in Go,
`@openvandra/keywire/state` in TypeScript), on one extension service, **16** unless the
application names another from 16 to 255.

## 1. Purpose and scope

Each collection is declared with one of two **modes**:

- **owned**: one Node is the authority. Clients mirror the collections they
  subscribe to and change them only through **commands** the application
  registers on that Node. There is no generic write.
- **shared**: no authority. Every participant holds a full replica and
  writes locally; replicas converge by last-writer-wins with tombstones and
  retention.

Both modes share one read model (versioned rows, change notifications, a
synced flag), one store contract, one set of limits, one wire envelope on
one service, and the same role checks.

The library provides: framing and bounds, subscriptions with cursors and
resets, command dedup (the outcome commits with the handler's store
writes), the TypeScript client outbox, logs, feeds (appended in the
store's transactions, retained, pushed and filtered per reader), queries, streamed and
verified blobs and channels (owned only), anti-entropy and merge (shared only), stores, the store
conformance suite, and role checks.

The application keeps:

- choosing each collection's mode and storage;
- command authorization beyond role (handlers see the peer and reject);
- each command's meaning, its receipts and approvals (modelled as rows and
  further commands), and making any effect outside the store idempotent
  (section 2.4);
- deciding about commands the client marks `uncertain` (section 2.4);
- persisting a client's mirror copies and pending commands across restarts;
- what each peer may see (sources handed the peer, a feed's filter,
  section 6).

TypeScript is a client and a shared participant; it serves no owned
collection. Go is all three.

## 2. Model

### 2.1 Names, collections and rows

A **name** is 1 to MaxName bytes of valid UTF-8 with no control character
(Unicode category Cc). Collections, row ids, logs, commands, queries,
channels, blob names and prefixes are names (a prefix may be empty only
where said). Names compare and sort by their UTF-8 bytes.

A **row** is:

| Field | Meaning |
|---|---|
| `id` | name, unique in its collection; a shared id at most the collection's MaxID |
| `version` | the store's sequence number of the row's last change, 1 to 2^63-1, strictly increasing across one store's history; meaningful only with the store's epoch |
| `data` | at most MaxValue bytes (shared: the collection's MaxValue); empty when deleted |
| `deleted` | a **tombstone**: kept so readers learn of the deletion |
| `stamp` | shared only: `time_ms`, `counter`, `writer` (section 2.6) |

A store has an **epoch** (16 random bytes) naming its history, a **head**
(its latest version, 0 when new), a **drop floor** (the version its latest
`Drop` consumed, 0 if none, section 4.1) and per collection a **floor**,
below which a cursor no longer resumes: a collection starts with the drop
floor of the moment it is created; dropping a tombstone raises it to at
least that tombstone's version, and `Discard` to the version it consumes.
A collection the store does not hold reads with the drop floor as its
floor. A store whose head reaches 2^63-1 refuses writes (`ErrFull`). A
store restored from a backup or copied must take a new epoch.

A collection is declared once per State (`Collection`, section 3):

- owned collections by name or by **prefix** (longest matching prefix
  wins), as they are often created per object; every concrete collection
  under a prefix counts toward the store's limits (section 7) from its
  first write until `Tx.Drop` removes it (4.1);
- shared collections by exact name, at most MaxCollections in all;
- a name no declaration matches is refused (`not_found`); a shared name
  that also matches an owned prefix fails Open.

| | owned | shared |
|---|---|---|
| writer | the Node, in `Update` or a command handler | any participant, in `Update` |
| conflicts | none: the Node serializes | last-writer-wins by stamp (2.6) |
| offline | TypeScript commands wait in a bounded outbox (2.4) | writes commit locally; sync carries them later |
| storage | Node: its store; client: the mirrors it subscribes to, bounded, in memory | full replica on every participant, bounded, persistent |
| storage class | persistent or live (2.8) | persistent only |
| logs, feeds, queries, blobs, channels, commands | yes (on the Node) | no |
| guests | per application policy (6) | never |
| tombstones dropped | past the collection's Tombstones count, oldest first | Retention after `time_ms` |
| removed whole | by `Tx.Drop` (4.1) | never: `Drop` refuses it |

### 2.2 Subscriptions and cursors

A **subscription** follows one collection: rows changed after a **cursor**
(`epoch`, `seq`), then changes as they commit. The server answers with
**batches**: rows in version order, the new cursor, and flags.

- First subscription (no cursor): `reset` is set; every live row follows.
- Resume: rows with `version > seq`, if the cursor's epoch is the store's
  and `floor <= seq <= head`. Otherwise the server starts over with
  `reset`.
- A **page** (`Store.ReadRows`) is one consistent snapshot: its epoch,
  floor, head and rows are of the same committed state. A batch's cursor
  is (page epoch, last row's version) when `more` is set, else (page
  epoch, page head).
- While resuming, a page whose epoch differs or whose floor passed the
  cursor turns the subscription into a reset. Inside a reset, a page whose
  epoch differs, or whose floor passed both the reset's cursor (the last
  version it sent) and the floor of the reset's first page, restarts the
  reset (a new batch with `reset`, from the start):
  a row sent earlier in the reset may have been deleted and its tombstone
  compacted since, and only a restart tells the client.
- `reset` means rows the client holds that are not sent before the next
  `synced` batch no longer exist; a row sent during a reset replaces the
  held one even if its version is not greater.
- `synced` is set on the batch that reaches the head. A reader is
  **synced** once it has received a synced batch and is not inside a
  reset. A synced batch is sent even when empty, so "no rows" is told
  apart from "not yet known".
- The server keeps no queue per subscriber: woken, it reads the latest
  rows, so a slow subscriber skips intermediate versions and costs no
  memory while its stream is full. Readers see the latest state, not every
  commit.
- A subscription lasts until the client ends the stream.

`Watch` on a State yields the same batches from the local store, for owned
and shared collections alike.

For a shared collection, synced means this device is an owner, or has
completed one sync exchange covering the collection with an owner since
it opened. It does not mean replicas
converged: entries a device's limits, skew or policy refuse stay
different.

> **An owner is synced at once.** An owner's shared collection reports
> synced as soon as it opens, before any exchange: a State is never given
> the roster, so it cannot tell whether other owners exist or what they
> hold. An owner just restored, or offline for a while, may therefore
> read rows other owners have since changed or deleted. An application
> that must not act on a possibly stale owner replica waits for an
> exchange itself (for instance, for a row another owner writes).

### 2.3 Authority

An owned collection's authority is the device that serves it: only its own
`Update` and command handlers write it. Two Nodes serving the same name
hold independent rows; a client chooses the Node it subscribes to. Only a
device the roster admits as an owner serves owned requests to others; a
member's State serves shared sync only. A store is served by one State at
a time.

### 2.4 Commands (owned)

A command is `(id, name, payload)`: `id` 16 random bytes the client
chooses, `payload` at most MaxPayload bytes.

- **Key**: (the sending device's static key, `id`).
- **Digest**: SHA-256 of `"keywire state command" 0x00 | len(name) u16 |
  name | payload`, integers big-endian.
- **Outcome**: digest, accepted with its result or rejected with code
  and message, and `at`, the State's outcome clock (below) at the commit
  that recorded it. A code is 1 to 64 bytes of `[a-z0-9_]`; a message at
  most 256 bytes of UTF-8. A result is at most MaxCommandResult bytes,
  empty if the handler set none; a rejection has none.

Execution on the Node, in order:

1. Access. A registered name: its registration must admit the peer's
   current role, and then `Authorize` must allow the peer (section 6), on
   every request, replays included; else `forbidden`. An unregistered name: a guest gets `forbidden` (so a guest
   cannot tell unregistered from refused); an owner or member gets
   `rejected{unknown_command}`, not recorded (registrations are fixed for
   the State's life). Nothing below runs for either. Then the command
   is admitted (5.1): its payload's declared length within the
   registration's cap (`too_large`), then its `Admit`, if any, before any
   of the payload is read; nothing below runs for a command refused there.
2. Key lock: at most Commanding commands, and beside them at most
   UnlockedCommanding unlocked ones (below), are in flight on the State
   at once (else `busy`). A command whose key is in flight with the same
   digest waits for that one and gets its outcome; if that one ended
   without an outcome (its requester's connection gone, a failed commit),
   nothing was recorded and the waiter takes the lock and runs the command
   itself. With another digest it gets `conflict`. The lock is held
   through step 5.
3. Reservation. The State keeps in memory `stored` (outcomes committed,
   read at Open) and `reserved` (one per command between this step and its
   end). If the key is recorded (looked up before any handler runs; the
   key lock keeps it from changing), the same digest gets the recorded
   answer and another `conflict`; nothing is reserved.
   Otherwise, if `stored + reserved` reaches MaxOutcomes, the State first
   commits a transaction of its own dropping at most 64 expired outcomes
   (lowering `stored`); if still full, `busy`, and the handler is not
   run. Else `reserved` rises by one. Expiry never shares a transaction
   with a handler, so no rollback can undo the room a reservation counts
   on.
4. Transaction A runs the handler. On success it records `accepted`, with
   the result the handler set (`Call.SetResult`), in the same transaction
   and commits: the handler's store writes, the outcome and its result
   commit together or not at all. A result past MaxCommandResult, or any
   non-empty result with a Store that cannot keep results (4.1), set at
   any time during the handler, fails the command as any other error
   (step 5, `internal`), whatever the handler returned: nothing is
   recorded, so no resend can replay the outcome without its result. A
   command that sets no result runs on such a store as before. With a
   store that keeps results, a result's bytes are reserved once the
   handler returned, as the count was in step 3, against
   MaxOutcomeBytes, which bounds the bytes of the results held
   (`storedBytes`, read at Open, plus `reservedBytes`; an empty result
   needs no room): past it, A is discarded, the State drops at most 64
   expired outcomes in a transaction of its own and runs the handler
   again in a new A; if still past it, `busy`. So a handler may run more
   than once for one outcome, as after a failed commit, and only its
   `Tx` writes of the run that commits are kept.
5. On a `*Rejection`, transaction A is discarded and transaction B
   records `rejected`, within the reservation. Any other error, or a
   commit of A or B that failed and kept nothing, records nothing and
   answers `internal`: a resend runs the command again. A commit failing
   with `ErrIndeterminate` is not such a failure: its outcome may have
   committed, so it answers `indeterminate`, and the State stops (4.1).
6. The reservation is released when the command ends, on every path: on
   a commit it becomes one of `stored`, its result's bytes part of
   `storedBytes`; on any failure it is dropped.

The handler's `Call` carries the command's key (`Peer` and `ID`), name and
payload. Only `Tx` writes commit with the outcome, feed appends
(`Tx.Append`, 2.10) included. Log appends, blob writes
and any effect outside the store happen outside the transaction: a crash
or failed commit may keep them without the outcome, and a resend runs the
handler again, so they must be idempotent by the key or written as rows.

**Unlocked commands.** A command registered with `HandleUnlocked` runs
its handler outside any transaction, so work that takes long (network
calls, starting processes, waiting on a lock of the application's) holds
up no other write. Steps 1 to 3 and 6 are the same, its key lock counted
against UnlockedCommanding instead of Commanding; steps 4 and 5 become:

- The handler runs with no `Tx`. It may call `Update` as it goes, each
  call a transaction of its own that commits on its own: no rejection,
  error or crash undoes it.
- Once it returned, one short transaction records the outcome:
  `accepted` with the result it set (a result's bytes reserved first, as
  in step 4; past MaxOutcomeBytes once expired outcomes are dropped,
  `busy`, nothing recorded, the handler not run again), or `rejected` on
  a `*Rejection`. Any other error, a result failing as in step 4, or a
  failed commit records nothing and answers `internal`; `ErrIndeterminate`
  answers `indeterminate`, as in step 5. The record is not cut by the
  request's context ending once the handler returned.
- Its context ends when the requesting connection ends, the State closes
  or the registration's deadline (5.1) passes; a handler returning an
  error then records nothing.

The key lock holds throughout, so a resend under the key waits for the
handler and takes its outcome, never running it a second time; once
recorded, the outcome answers resends and read-backs as any other. A run
that records nothing (an error, a crash, a failed record) may have
committed some of its `Update`s and made other effects, and a resend runs
it again: every effect of an unlocked handler must be idempotent by the
key.

The reply is `accepted{result}` or `rejected{code, message}`; other
effects are seen only through subscriptions. The result is what makes a
state change that hands something back safe to retry: a handler that
creates something and sets its id, or a one-time link, as the result
answers a resend, a waiting duplicate (step 2) and a read-back with the
same bytes, the handler not run again. A query, which has no outcome,
should not change state to the same end.

**Retention.** An outcome is kept until the **outcome clock** has advanced
OutcomeAge past its `at`, and never dropped younger to make room (`busy`
instead). The outcome clock is milliseconds of the State's running time,
not wall time: it advances by the monotonic clock while the State is
open, is saved in every transaction that records or drops an outcome, and
resumes from the saved value at Open. Wall clock steps cannot shorten
retention; time the Node is down does not count, which only lengthens it.

The State keeps its outcome metadata in the persistent store
(`StoreTx.OutcomeMeta`): the outcome clock, the OutcomeAge it last served
under, the store epoch it belongs to, and `outcome_epoch`, 16 random
bytes. At Open it draws a new `outcome_epoch`, and drops every outcome,
when the metadata is absent, belongs to another store epoch (a new or
restored store, 4.1), or recorded a longer OutcomeAge than the one now
configured: a client relying on the old window must learn it no longer
holds. `Info` reports OutcomeAge, MaxOutcomes and `outcome_epoch`.

**TypeScript client outbox.** A `Remote` keeps at most MaxPendingCommands
unanswered commands, whose payloads total at most MaxPendingBytes; past
either, `command()` fails at once (`TooManyPending`). The payload is
copied when accepted, and the outbox keeps its copy intact while it may
send the command or send it again; once the command settles, on every
path (accepted, rejected, uncertain, a Failure, withdrawn, aborted or the
Remote closed), the copy is zeroed and dropped. `PendingCommand`s handed
out before are copies of their own and keep their bytes. A pending command is sent under its id on the
current link to its Node and again on each new one, until answered or
withdrawn. `busy` is not an answer: the command did not run and is sent
again after a pause. `indeterminate` is not an answer either: the Node
cannot tell whether the command committed, so it becomes uncertain. Any
other Failure, `internal` included, is one: `command()` rejects with it,
and since `internal` recorded nothing the application may submit the
command again under the same id. Three stops:

- It becomes **uncertain** once its age passes OutcomeAge less a margin
  (1% of OutcomeAge, at least 1 min). Age is counted from its first send,
  when the Node's window for it opens: by the monotonic clock in this
  process, plus, for a resumed command, the wall time from its `sinceMs`
  (the wall time of its first send; of its submission until then) to the
  resume.
- It becomes uncertain if it was sent under one `outcome_epoch` and the
  Node now reports another: the Node may have lost its outcome.
- It becomes uncertain if the caller aborts it (`signal`) after it was
  sent once; aborted before any send it is withdrawn and rejects with the
  abort reason. Either way the outbox holds it no more and never sends it
  again, so its copy of the payload is zeroed and dropped, as on every
  settle; a command
  made uncertain so is settled from the caller's own copy (a
  `PendingCommand` it kept), as any uncertain one is.

An uncertain command is not sent again: `command()` rejects with
`Uncertain` carrying the id, and the application reads state and decides
(drop it, or submit it as a new command with a new id). A command never
sent yet (no `epoch`) is uncertain by neither epoch nor age: no Node has
seen it. The age stop is read against the OutcomeAge of the Node's
current `Info`, so it applies from the first send on. Nothing is persisted by the library:
`pendingCommands()` returns a copy of every pending command in full (id,
name, payload, `sinceMs`, epoch), at most MaxPendingCommands of them, for
the application to keep; `resume(p)` submits one again after a restart.
The resend guarantee across a restart is conditional: it holds if the
client's wall clock did not step back between `sinceMs` and the resume.

`watchPending(f)` tells the application when to keep them, so it need not
guess. `f` gets a copy of every pending command now, and again after each
change: a command submitted or resumed, a command given the
`outcome_epoch` it is first sent under (its `sinceMs` resets then), and a
command settled or withdrawn. Calls to one `f` run one at a time, in
order. While a call runs, the changes after it are coalesced into one
next call holding the commands as they are then. So a watcher holds at
most one snapshot in flight, and a later save never finishes before an
earlier one.

Writing ahead is possible. A command is first sent under an epoch only
once every watcher has settled a call that saw it with that epoch,
whether the call resolved or rejected. Any launch obeys this rule,
including a new link, the same link again, and a retry, so a durable copy
holding the epoch can exist before the Node could run the command. Once
released, the command is checked again against the current link's epoch
and window. A command never sent whose Node now reports another epoch
takes the new one, and waits again. What `f` throws or rejects with is
dropped. A command is held before any watcher is told of its epoch, so a
watcher that launches again from within its call finds it held. At most
16 watch one Remote; one more throws `RangeError`. A watcher unwatched
while its call runs still counts until that call ends. Unwatching
releases what that watcher held at once.

A command waiting on its watchers has an epoch but has not been sent. An
abort or a close then withdraws it rather than making it uncertain. A
resumed command kept with an epoch counts as sent, since an earlier run
may have sent it, and goes at once.

**Go client.** `Client` is connection-scoped and has no outbox: `Command`
and `CommandResult`, which returns the result, send once; if the connection ends, or `ctx` ends, after the command was
sent and before the answer, or the Node answers `indeterminate`, it
returns `ErrOutcomeUnknown`, and the
caller may send again with the same id within the same window.

**Reading an outcome back.** `read_outcome{id}` asks for the outcome of
the command keyed by the requesting device's own key and `id`; no other
key can be named, so it tells nothing about another device's commands.
Each recorded outcome keeps the command's name (at most MaxName bytes,
counted in the outcome's size), and so does each reservation, so the
read-back is authorized for that command's name, as a resend would be
(below). The answer carries the Node's current `outcome_epoch` and one
of:

- `accepted{result}` or `rejected{code, message}`, with the recorded
  digest: the command ran and this is its answer, as a resend would get
  it;
- `pending`: a reservation under that key is held now (the command is in
  flight); a reservation takes precedence over a recorded outcome;
- `unknown`: no outcome is recorded under that key now.

Only `accepted` and `rejected` are definitive. `unknown` is not proof the
command never runs: a request still buffered on an ended connection may
yet start. Within the window, a resend under the same id remains the way
to settle; the read-back saves sending the payload again when the outcome
exists. The Go `Client.Outcome` (`Client.OutcomeResult` with the result)
and TypeScript `Remote.outcome` send it;
the outbox does not use it.

The lookup never takes the update lock and never waits for a handler.
It reads the in-memory reservations first (under the key-lock table's
own mutex, held only for the lookup): a held reservation answers
`pending` at once. Otherwise it calls `Store.Outcome`, a read-only
lookup from one committed snapshot that never waits for an Update in
progress (MemStore reads its committed copy; the SQLite
store reads on another pooled connection, as a WAL snapshot). A command
moving from pending to committed is seen as `pending` or as its recorded
outcome, never `unknown`: the reservation is released only after the
outcome has committed.

Authorization follows the lookup, which may learn the command's name
but never tells it:

- an outcome or a reservation was found, with the command's name N: the
  registration of N must admit the peer's role, and `Authorize` must
  allow kind `ReadOutcome` with name N; then `pending` or the outcome;
- nothing was found: some command registration must admit the peer's
  role, and `Authorize` must allow kind `ReadOutcome` with an empty name;
  then `unknown`;
- otherwise `forbidden`, the same answer in every case, so a refused
  peer cannot tell a known id from an unknown one.

### 2.5 Logs (owned)

A log is an append-only sequence of entries (each at most MaxValue bytes)
with an epoch, a first retained offset `start` and `head`, the offset of
the next entry. Entries live outside the store, in a `LogSource`:

- `ReadLog(ctx, peer, log, from, limit, maxBytes)` returns, for the peer
  asking (any role: each may see its own view), a `LogPage{Epoch,
  Start, Head, Entries}`: entries from `from` on, contiguous, at most
  `limit`, stopping before their bytes exceed maxBytes but at least one if
  any; none if `from` is outside `[Start, Head)`. The library checks every
  page against these bounds and PageEntries/PageBytes; a page breaking
  them fails the request `internal`, and a `*Rejection` refuses the peer
  with its code.
- A log subscription sends entries from an offset in the client's epoch,
  then tails as `LogChanged` wakes it. If the epoch differs or the offset
  is outside `[start, head]`, it resets: the batch carries `reset`, the
  source's epoch and the offset it starts from, `start`. `tail` n starts a
  reset at `max(start, head - n)`; and a subscription with `tail` n
  resuming (its epoch, its offset within `[start, head]`) more than n
  entries behind the head (`head - offset > n`) starts over so, with a
  reset, rather than be sent entries it would not keep. A batch carries
  `synced` when it reaches the head as the Node read it for that batch
  (`offset + len(entries) >= head`), so that a client told a catch-up
  longer than a page in several batches knows the last. The first batch
  of a subscription is sent even with no entries (an empty log, or a
  client resuming at the head), synced; after it, a batch always has
  entries.
- `ReadLog` (the request) reads once the entries just before `before`,
  at most `limit` (at most PageEntries), and answers in one batch or more,
  the latest first: the first ends at `before`, each next ends where the
  one before it starts, and each holds at most PageBytes (a single entry
  may exceed it). The Node then ends the stream; it sends an empty batch
  only when there are no entries at all, so an answer has at least one.
  Fewer than `limit` come when the log starts later, or is trimmed while
  read: a trim found mid-read ends the answer at the log's new start. It
  fails `stale` if the log moved to another epoch, or, before its first
  batch, no longer keeps `before`. A client wanting no more resets the
  stream. To find each page the Node reads back a window of entries
  before its end (64 at first, then twice the last page's count) and
  doubles it while all it read fits a page, so it reads little more than
  it sends, holding at most a page and one entry besides the page it
  reads. Clients check that each batch ends where the later one began,
  under the epoch asked, and return the entries in log order.

`MemLogs` is a bounded in-memory LogSource: at most Logs logs, each
trimmed to its last Entries entries and Bytes bytes (`start` advances);
an append to a new log past Logs fails `ErrFull`.

### 2.6 Shared rows

A shared row carries a **stamp**: `time_ms` (1 to 2^53-1), `counter` (0 to
2^32-1) and `writer` (the writing device's static key, 32 bytes, not all
zero). A device holds at most one row per id per collection; a deleted id
stays as a tombstone until Retention after its `time_ms`, then is purged.

**Order.** Of two writes of an id, the greater wins, compared in turn by
`time_ms`, `counter`, `writer` (bytes), `deleted` (a tombstone is
greater), and `data` (bytes, a longer value greater when one begins the
other). Any two different writes are ordered, so devices that hold the
same writes hold the same rows.

**Clock.** A device writes at `time_ms` = the greater of its clock (Unix
ms, at least 1) and the greatest `time_ms` it holds in the collection. If
that is the greatest held, `counter` is the greatest held at that time
plus one, or, if that counter is 2^32-1, `time_ms` is one more and
`counter` 0; otherwise `counter` is 0. A new write so wins over every row
the device holds.

**Merging.** A device takes an entry if, in this order:

1. it is valid under the device's limits for that collection;
2. its `time_ms` is no more than MaxSkew ahead of the device's clock (an
   entry further ahead is taken once it is not);
3. it is not a tombstone older than Retention;
4. it wins over the row held for its id, if any;
5. taking it keeps the collection within MaxEntries rows and MaxBytes
   bytes (each row counts its id's and data's bytes);
6. its sender may give it (section 6).

An entry a peer sends whose id or value passes only this device's limits
fails step 1 and is left; one of a shape no device takes (a writer not 32
bytes, no time, a tombstone with a value, an id or value past the State's
MaxName or MaxValue) breaks the exchange (5.3). Step 2 applies neither to
rows a device kept, as it opens, nor to its own
writes. A device's own write is refused (`ErrFull`) if it would pass
MaxEntries or MaxBytes, and asks `Allow`.

`version` stays the local store's sequence number; stamps are what devices
compare. The library holds each shared collection's index (ids, stamps,
bucket digests) in memory, bounded by MaxEntries and MaxBytes, and does
all purging and merging itself; the store only keeps rows.

**Participants.** Each shared collection declares who replicates it:

- `Owners` (default): only devices the roster admits as owners. Members
  never receive its entries or digests and never store it.
- `Admitted`: every admitted device, owners and members. The application
  opts in.

**Own role.** A State learns its own role from the core it is attached
to, with no connection needed. `Open` loads nothing shared: every shared
collection is **closed** (reads, writes and sync fail `ErrNotReady`)
until the State's extension is attached. Attach (called by `keywire.New`,
or as the TypeScript Client is made) hands the State the Network's key and
its `RoleFeed`, bound to the same roster the core admits by (3.1, 3.2).
The feed's snapshot is `RoleState{Role, Generation, OwnerSince,
AdmittedSince}`: `Generation` rises on every change of this device's own
role; `OwnerSince` (`AdmittedSince`) is the generation at which it last
became an owner (admitted): an owner made a member stays admitted, so its
`AdmittedSince` does not change. The core updates the feed on every roster
change and on its periodic admission check, as a member's standing can
lapse with no roster change; in TypeScript, whose roster has no watch, on
every roster sync and on that check (60 s). At attach `Generation` is 1, and each `Since`
is 1 if the device holds that standing then, else 0. All three are at
most 2^53−1 in both runtimes; a change that would pass it closes the
feed instead (below). A replica validated at generation `g` is
kept only if the role still allows it and the matching `Since` is at most
`g`, so owner → member → owner between two looks is never mistaken for
"still an owner".

At attach, a State that is not an owner discards every `Owners`
collection that holds a row before loading any, and one not admitted discards the
`Admitted` ones too; then it loads the rest and opens them. On every
signal of the feed it applies the same rule:

1. it marks each collection that fails the rule closed in memory, at
   once: local reads and writes fail `ErrForbidden`, its sync streams
   end, and watchers see a `reset` with no rows;
2. it takes the State's update lock, which every update and merge holds
   from staging to publish, so none in flight can publish into the
   collection after this point (each rechecks the closed mark before
   publishing);
3. it commits `StoreTx.Discard` for the collection (rows gone locally, no
   tombstones written, so nothing replicates) and drops its index.

If the Discard fails, the State stops (`ErrStopped`, as in 4.1): no retry
loop, and the replica is never readable again from this State. A device
promoted later starts the collection empty, opens it and syncs it.

**Opening is revalidated.** Every open, at attach and after a promotion,
runs the same way: read the feed's state and keep its generation `g`;
discard what the store holds of any closed collection whose rows were
last validated at a generation the rule now refuses (rows kept from
before attach count as validated at generation 1; a discard validates
the emptied collection at the generation it ran at), even when the role
allows the collection again; load the allowed collections while they
stay closed; then, holding the update lock, open them only if the State
has not stopped, the feed has not ended (its `Closed` flag is read
directly, since ending need not raise the generation and its signal may
lag) and the feed's generation is still `g`. Otherwise the
loaded indexes are dropped unopened and the procedure runs again for the
current state. A role-loss close always happens at a generation above
any `g` captured before it, so a load that was in flight can never reopen
what role-loss handling closed, and owner → member → owner during a load
discards that load (by `OwnerSince`) rather than publishing it: a
collection whose `Since` passed `g` is discarded from the store
(`StoreTx.Discard`) before the procedure runs again, so the rows held
before the demotion are not loaded again under the new promotion.

**Readiness.** A State is ready once its first open has completed. Until
then, every incoming shared stream is reset with code 2 (not ready)
before any summary, and the State only records the connections its
extension is told of (`Connected`/`Ended`, bounded by the core's
connection limits); when it becomes ready it opens a shared exchange on
each one still current, so an exchange refused early is not lost.
Exchanges are duplex (5.3), so one opened by either end suffices. In Go,
`Attach` loads synchronously and `New` starts no connection before it
returns, so a Go State is ready when `New` returns. In TypeScript
`attach` returns at once and loads in the background; `ready()` settles
when the first open completes, or rejects with `Stopped` if the State
stops or is closed first, after which no pending load opens or
publishes anything.

**Feed end.** A feed ends when its core closes, when the core's
constructor fails after making it, or when its generation or its roster
count would pass the bound (2^53-1; fail closed, as neither may wrap): Go closes `Changed()` and `State().Closed` becomes true; TypeScript
calls each listener a last time with `state().closed` true, then removes
them. A State whose feed ends stops (`ErrStopped`): shared collections
close, streams end, and calls fail until the application closes it. A
State lives with one core; it cannot be attached again.

**Hazard.** Last-writer-wins decides by stamp, not by intent. A participant
that writes while offline, or whose clock runs ahead (up to MaxSkew), can
silently replace a value written later elsewhere, and one away longer than
Retention can bring back a deleted row. For data that decides where
requests or credentials go (an endpoint, a key, an access rule), that
means traffic or secrets may go to an old or removed destination with no
error. Keep such data out of shared collections: use an owned collection
on one Node, or keep it per Node. Use shared collections where a lost
concurrent edit is acceptable, and `Owners` for anything secret.

### 2.7 Queries, blobs, channels (owned)

- **Query**: a one-off read the Node works out (`QuerySource`), args at
  most MaxQueryArgs or the registration's cap, answer at most
  MaxQueryResult, within QueryTimeout; at most Querying answered at once
  across connections, else `busy`.
- **Blobs**: streamed, resumable, verified reads from a `BlobSource` and
  writes into a `BlobSink`, each holding at most one chunk and a hash
  list in memory whatever the blob's size (section 2.9).
- **Channel**: a named two-way message stream to a handler, opened with a
  payload of at most MaxPayload or the registration's cap, each message
  at most MaxChannelMessage; at most ChannelsPerConn open per connection,
  else `busy`. Live-only data such as in-flight token streams travels here
  or in a live collection (2.8) and is never persisted.

### 2.8 Storage classes

An owned collection is **persistent** (default) or **live**. Live
collections are held by the library in an internal memory store, bounded
by LiveRows and LiveBytes, with its own epoch, new at every Open; they are
never persisted. Outcomes and shared collections are always persistent.

An `Update` or command touching both classes commits in one step:

1. The library stages live writes in memory while the handler runs,
   checking them against the live limits (else the update fails `ErrFull`
   and nothing commits).
2. It commits the persistent transaction (with the outcome, if any).
3. If that succeeds it publishes the staged live writes; publishing a
   checked write set to memory cannot fail. If it fails, the live writes
   are discarded.
4. Only then does it wake subscribers and watchers, of both classes: no
   observer sees the persistent half of an update before its live half.

Updates are serialized per State, so no other write interleaves. After a
crash, persistent writes and outcomes are kept and live ones are gone: a
command recorded `accepted` may have lost its live effects, and live
subscribers reset on the new epoch. The live store is not pluggable.

### 2.9 Blobs (owned)

A **blob** is 0 to MaxBlob bytes that a Node reads from a `BlobSource` or
takes into a `BlobSink`. It is streamed and verified in **chunks**, so
neither end holds more of it than one or two chunks and its hash list,
whatever its size, and a read or write cut off resumes where its last verified
chunk ended. Exchanges in section 5.3.

**Chunks and digest.** With C the ChunkSize (section 7), a blob of `size`
bytes has `n = ceil(size / C)` chunks: chunk `i` is bytes `i·C` up to
`min((i+1)·C, size)`, so every chunk holds C bytes but the last, which
holds 1 to C. A blob of size 0 has no chunk.

- A chunk's **hash** is SHA-256 of its bytes.
- A blob's **hash list** is its chunks' hashes in order, `32·n` bytes.
- Its **digest** is SHA-256 of its hash list. An empty blob's is SHA-256
  of nothing, `e3b0c442…7852b855`. Unlike keywire's other hashes, these
  carry no domain prefix: plain SHA-256 lets standard tools compute a
  chunk's hash and a blob's digest (hash each chunk, then hash the
  concatenated hashes), so an application can check a blob outside
  keywire. Chunk size and size are fixed per blob, so the encoding is
  unambiguous without a prefix.
- n is at most **MaxBlobChunks = 65536**, a fixed protocol bound. MaxBlob
  is bounded by `MaxBlobChunks × C`, so a hash list is at most 2 MiB and,
  at the defaults, at most 128 KiB.
- A **chunk boundary** is a multiple of C up to `size`, or `size` itself.
  Reads and writes resume at chunk boundaries only.
- `HashBlob` (Go) computes a hash list and digest from an `io.ReaderAt`
  in one pass, holding one page; the TypeScript client does the same
  internally. `testdata/vectors/state/blob.json` pins both (section 8).

The hash list always travels ahead of the chunks. Its receiver checks it
against the digest before it takes any chunk (`digest`), then holds each
chunk until it is whole, checks it against its hash (`corrupt`), and only
then passes it on. No unverified byte reaches a caller, a sink or an
application writer.

A digest depends on C as well as on the bytes. C is therefore one value
for an application, set alike on all its devices. Each blob request
states its opener's C, and a Node with another refuses it before any
byte or hash (`chunk_size`), rather than failing later on a digest. With
one C a digest names content: equal bytes have equal digests on every
device. That lets a sink find an earlier attempt of the same upload, and
name equal bytes alike.

**Read.** The client asks for a name, a variant and a starting offset
`from`, a chunk boundary (0 for the whole blob).

- `variant` is the application's, opaque to the library and at most
  **64** bytes (`MaxVariant`). It says which form of the blob to read (a
  smaller copy of a picture, a page of a document), and is empty for the
  blob as kept. The source makes the form, or refuses it with a
  `*Rejection`.
- `BlobSource.OpenBlob(ctx, peer, name, variant)` opens the blob for the
  peer asking. It says there is none (`not_found`), refuses with a
  `*Rejection`, or returns a `BlobReader`. The reader states `Size`,
  `Digest` and `Hashes` (the hash list at the State's C) and reads bytes
  with `ReadAt`. The Node closes it once, on every path, when the read
  ends.
- Before sending anything, the Node checks that `Size` is at most MaxBlob
  (`too_large`). It also checks that `Hashes` holds exactly n hashes and
  that their SHA-256 is `Digest`; if not, it answers `internal`. It then
  sends the size, digest and hash list, then the chunks from `from`. It
  hashes each chunk as it reads it from the reader, page by page. A chunk
  that does not match its hash ends the read with `internal`; the client
  has not passed that chunk on.
- Resuming, the client also states the digest of the blob it resumes:
  required when `from` > 0, and sent whenever it is known, `from` 0
  included (an attempt after the head that lost its link before the
  first chunk resumes at 0 and must not take another blob under the
  first one's size and digest). The Node checks it whenever it is
  present: a Node whose blob now has another digest answers `changed`
  before sending anything else, and the caller starts again from 0. A
  variant made afresh on each read resumes only if it is made the same,
  byte for byte.
- The client checks the head against its own bound before it allocates
  the hash list (`too_large`). It checks the hash list against the digest
  (`digest`) and each chunk against its hash (`corrupt`). It hands each
  chunk to the caller whole, once verified. So the caller always holds a
  whole number of verified chunks from `from`, and where they end is a
  chunk boundary to resume from.
- A source that keeps no hash list makes one with `HashBlob`, at the cost
  of reading the blob once more. A source that serves what its own sink
  took keeps the list `Commit` gave it (below).
- At most Reading blob reads are served at once across connections, else
  `busy`. The read fails `timeout` when no chunk completes within
  BlobIdle, or when the attempt passes BlobTimeout. A read is held up by
  a client that does not read, so its frame may be half written when the
  deadline comes: the Node then resets the stream with code 1 rather
  than send the Failure (section 6), and only `OnRefused` sees
  `timeout`.

**Write.** The client first reads its bytes once to hash them. It then
declares the prefix, `size`, its C and the digest. The Node:

1. finds the sink registered for the prefix, and checks Access, then
   `Authorize`;
2. checks `size` against its own MaxBlob (`too_large`) and the chunk size
   against its own C (`chunk_size`);
3. takes a Writing slot, else `busy`. BlobTimeout and BlobIdle run from
   here;
4. calls `BlobSink.BeginBlob(ctx, peer, prefix, size, digest)`. The sink
   refuses with a `*Rejection` (for example `too_large`, by its own bound
   for this peer, or `busy`), or returns a `BlobUpload`;
5. asks `Held()`: the bytes the sink already keeps, verified, from an
   earlier attempt with the same size and digest. Held is 0 or more, a
   chunk boundary at most `size`; anything else is the sink's error
   (`internal`, after `Abort`);
6. answers with Held. The client sends the whole hash list, then the
   chunks from `Held / C`, then closes its write side;
7. checks the hash list against the declared digest before any chunk
   (`digest`);
8. checks each chunk against its hash (`corrupt`) before it calls
   `WriteChunk(ctx, index, data)`. Chunks come in ascending order from
   `Held / C`, each once, one call at a time; `data` is valid only for
   the call;
9. once the last chunk has been written and the client has closed its
   write side, calls `Commit(ctx, hashes)`, which names the blob. The
   hash list is valid only for the call; a sink that serves the blob
   later keeps a copy for its source's `Hashes`. A sink names equal bytes
   alike.

`Commit` is called only when every chunk from 0 to `size` has been
verified, in this attempt or, by Held, in an earlier one. Any other end
calls `Abort(ctx)` instead: a short close (`short`), a cut, cancellation,
BlobIdle or BlobTimeout (`timeout`), a refused hash list or chunk, a `WriteChunk`
error. `Abort` is called exactly once, with a context of its own bounded
by RequestTimeout. Once `Commit` has been called, neither is called
again. The sink may keep the chunks `WriteChunk` took before an `Abort`,
and tell them as Held to a later attempt. An incomplete or unverified
write never names a blob.

Held is the sink's word. keywire does not reread the bytes it covers:
they were verified against the same hashes, since the digest is the same.
Where partial uploads live, for how long, and when they are discarded is
the sink's business; keywire never asks. The sink also decides who may
resume an upload. One upload shared across peers lets a peer that knows
only a digest learn that someone else is uploading it, and, when Held
equals `size`, commit those bytes without ever having them. A sink keys
held uploads by peer, or by whatever else the application trusts. Two
attempts on one upload at once are also the sink's to order or refuse.

**Resumption.** A Go client never retries. To resume, the caller calls
`ReadBlob` again with the `BlobInfo` the cut one returned, or `WriteBlob`
again with the same bytes, which resumes from the sink's Held. A
TypeScript Remote asks a read or write again over the next link, as it
asks every request (3.2), and resumes it there. Each attempt is a new
request: Access, `Authorize`, the Reading or Writing slot, BlobIdle and
BlobTimeout apply to it afresh.

**Timeouts.** Both apply to reads and writes, on the Node:

- **BlobIdle** bounds the time between chunks. It runs from the slot
  being taken, and starts again each time a chunk completes: sent whole
  to the transport on a read, verified and taken by `WriteChunk` on a
  write. The hash list counts as the first chunk. A blob with no chunk
  to send gets BlobIdle for its head and hash list and the close.
- **BlobTimeout** caps the whole attempt, from the slot being taken.

The application's callbacks run within them too: `OpenBlob`,
`BeginBlob`, `WriteChunk` and `Commit` are each given a context ending
at the earlier of the two deadlines as they are called. `ReadAt` takes
no context, so a source slower than BlobIdle is caught once its chunk is
read. A chunk completes only if both deadlines still stand when its work
ends: a deadline that passed during the work fails the attempt, rather
than being renewed by the chunk.

Either one passing fails the attempt with `timeout`. The next attempt
resumes from where this one ended, so a slow link still makes progress.

### 2.10 Feeds (owned)

A **feed** is an append-only log a Node keeps in its own persistent store
and writes in its own transactions, served to each reader through a
filter. Unlike a log (2.5), whose entries live outside the store, a
feed's entries commit with the update that appends them: an application
recording what happened beside the state change it made appends in that
change's transaction (`Tx.Append`), so an entry is never kept without
its change, nor the change without its entry, and entries are in the
order the updates committed. Each Node keeps only its own feeds; nothing
replicates them. A client reaches another Node's feed over any
connection to that Node, a Node-forwarded one included (paths.md): the
connection is end to end, so the Node keeping the feed authorizes and
filters, and the forwarding Node sees only ciphertext.

**Entries.** An entry is `(seq, time_ms, data)`: `seq` its sequence
number, 1 for a feed's first entry and one more for each next, up to
2^63-1; `time_ms` the Node's clock (Unix ms, at least 1) at the update
that appended it, raised to the previous entry's if the clock stepped
back, so times never decrease within a feed; `data` the application's
bytes, at most MaxValue. Within an update, appends take consecutive
numbers in the order made. An update that fails or rolls back (an error
from its function, a command handler's error or `*Rejection`, a failed
commit) keeps none of its entries and takes no number: the next append
takes the number the lost one took.

**Epoch.** A feed's life is named by its **epoch**, 16 bytes:
`SHA-256("keywire state feed epoch" 0x00 | store epoch | nonce)`, first
16 bytes, where `nonce` is 16 random bytes the store draws when it
creates the feed (its first append, and its first after a `DropFeed`),
16 zero bytes for a feed the store does not hold. A store restored or
replaced takes a new epoch (2.1), so every feed in it does; a feed
dropped and written again does. A cursor is `(epoch, seq)`: every entry
up to `seq` of that life was read or withheld.

**Retention.** A feed keeps its last MaxEntries entries (the
declaration's, default 10000) and, if MaxAge is set, none appended longer
ago. The application sets both; keywire's default keeps 10000 entries
and no age limit, and the store's limits bound all feeds together
(4.1). Trimming drops a prefix: `start`, the lowest number kept, rises;
`head` is the last number appended; `start = head + 1` when none is kept.
Retention by count runs inside each update that appends, after its
function returns, so an entry past MaxEntries never commits. Retention by
age runs there too, and every FeedSweep (1 min) in transactions of the
State's own, at most 64 feeds each, so a quiet feed ages out as well: an
entry may be served up to FeedSweep after passing MaxAge. `DropFeed`
removes a feed whole; written again, it starts at 1 under a new epoch.

**Head.** An update reads a feed's **head cursor**, `(epoch, head)` as
its own writes leave them (`Tx.FeedHead`; for a feed the store does not
hold, `head` 0 under that feed's epoch), in the same transaction as the
rows it reads. Updates are serialized, so a reader that follows the feed
from that cursor once the update committed is sent every entry appended
after those rows were read, and none before: state and feed are taken
at one point. The cursor is the update's: if the update does not commit,
it names nothing.

**Reading.** A reader asks for the entries after its cursor; with none,
from the feed's start. Each answer is a **batch**: `reset`, `epoch`,
`entries`, `next` (the cursor's new `seq`), `missed` and `synced`. The
Node reads one page from one committed snapshot (at most PageEntries
entries and PageBytes of data, at least one entry if any), then:

- `reset` if the reader has no cursor, its epoch is not the feed's, or
  its `seq` is past the head: the reader drops what it held of the feed,
  and entries follow from the start. `missed` is 0.
- Otherwise, if the cursor's `seq + 1` is below `start`, the entries
  between were trimmed before the reader read them: `missed = start -
  seq - 1`, and entries follow from the start. A reader that fell behind
  is told how far, never silently.
- Each entry of the page is offered to the feed's **filter**, on the
  Node, with the reader as the roster admits it now; an entry it refuses
  is **withheld**: not sent, its number passed. A reader never receives an
  entry the filter refused it.
- `next` is the last number the page looked at (with no entry, the
  greater of the cursor's `seq` and `start - 1`), and `synced` is set when
  `next` reaches the head as the Node read it.

So entries in a batch are ascending, each above the cursor's `seq` plus
`missed` and at most `next`. What a reader can learn of what it does not
see is how many numbers passed, never their entries; a reader that
must not learn even that reads a feed of its own.

**Subscribing.** A subscription is pushed: the Node reads and sends
batches until the reader is synced, then waits for an update that
changes the feed, reads again, and sends what the reader may see. It
sends a batch when it holds entries, or news: the first batch (even
empty, so a reader learns it is synced), a reset, a loss (`missed`), or
`synced` after a batch that was not. Entries the filter withholds while
the reader follows the head send nothing, so the reader does not learn
when they come; its position moves on at the Node, and a reader that
resumes later from its own cursor is read past them again. A reader
resumes from its cursor on any new connection or path, and is sent only
what follows it.

The Node keeps no queue per subscriber, as for rows (2.2): woken, a
subscription reads its next page, from the store or from the feed's tail
in memory (below), so a slow reader costs the batch in hand and nothing
more, and an append never waits for any reader. A subscriber that leaves
a batch untaken for FeedStall (30 s) is cut off: the Node resets the
stream with code 3, and the reader subscribes again from its cursor.

**Following locally.** The Node follows a feed of its own store as a
peer subscribes to it (`State.SubscribeFeed`): the same batches, from the
same cursors, unfiltered, with no connection and no Access or
`Authorize` check. Each batch is read when the reader asks for the next,
on its own goroutine, so nothing is queued for it and nothing cuts it
off for lagging; it ends when its context ends, when it is closed, or on
the first error. With a cursor from `Tx.FeedHead`, a Node reads its state
and follows what is appended after it, missing and repeating nothing.

**Tails.** The State keeps, for each feed some subscription follows, the
feed's meta and last entries as its last committed update left them, set
after the commit and before the feed's subscribers are woken: at most 64
feeds, each its last 256 entries and 256 KiB of their data (an entry
larger is not kept), 16 MiB in all; a feed past 64 is read from the store.
A page wholly within a tail is read from it, and equals what the store
would read; any other from the store. So subscribers at a feed's head
cost no store read each.

**Authorization.** A feed request names the feed; Access (by role) and
then `Authorize` (`KindSubscribeFeed`, `KindReadFeed`) admit the reader to
the feed at all, on every request and again for every open subscription
when they are re-checked (section 6); the filter then decides each entry.
A guest asking for a feed not declared gets `forbidden`, a member or owner
`not_found`. The filter runs on the reader's goroutine, outside the
State's locks, once per entry per reader read: it must be quick and must
not block.

## 3. API

### 3.1 Go (`go/state`)

```go
const DefaultService = 16

type Mode uint8         // Owned = 1, Shared = 2
type Storage uint8      // Persistent = 0, Live = 1
type Participants uint8 // Owners = 0 (default), Admitted = 1
type Access uint8       // Members = 1 << 0, Nodes = 1 << 1, Guests = 1 << 2, Local = 1 << 3 (commands and queries only); NoPeers = 1 << 7 (alone); zero is refused

type Collection struct {
	Name         string // exact name; or a prefix if Prefix (owned only)
	Prefix       bool
	Mode         Mode
	Storage      Storage      // owned only
	Access       Access       // owned only, required: who may subscribe; NoPeers for local use only
	View         RowView      // owned only, optional: serves every peer's subscription, of any role, instead of the store
	Tombstones   int          // owned only: tombstones kept; 0 takes the default
	Participants Participants // shared only
	Shared       SharedLimits // shared only; zero fields take defaults
	// Allow decides whether writer may write id; asked of this device's own
	// writes and of a member's entries, outside the State's lock. Nil
	// allows every participant.
	Allow func(writer keywire.Key, id string) bool // shared only
	// Compress: rows of the collection this device sends go compressed
	// (subscription batches, sync batches), section 5.5. Off by default;
	// never on a collection holding secrets (credentials, tokens, keys).
	Compress bool
}

type Limits struct {
	MaxName, MaxValue, MaxPayload                   int
	PageEntries, PageBytes                          int
	MaxQueryArgs, MaxQueryResult, MaxChannelMessage int
	ChunkSize                                       int    // blob chunks; alike on every device (2.9)
	MaxBlob                                         uint64 // at most MaxBlobChunks × ChunkSize
	Querying, Reading, Writing, Commanding          int
	UnlockedCommanding                              int // 2.4: commands of HandleUnlocked in flight, beside Commanding
	ChannelsPerConn, SyncsPerConn, MaxCollections   int
	TxRows, TxBytes                                 int
	LiveRows, LiveBytes                             int
	MaxOutcomes                                     int
	OutcomeAge                                      time.Duration
	MaxCommandResult, MaxOutcomeBytes               int // 2.4; MaxCommandResult derived when zero (7)
	Authorizing, AuthorizeQueue                     int
}
func DefaultLimits() Limits
func (l Limits) WithDefaults() (Limits, error) // zero takes the default; out of bounds is an error
func FrameBound(l Limits, c []Collection) (int, error)

type SharedLimits struct {
	MaxID, MaxValue, MaxEntries, MaxBytes int
	Retention, MaxSkew                    time.Duration
}

type Options struct {
	Service     uint8 // DefaultService if 0
	Limits      Limits
	Collections []Collection
	Feeds       []Feed // 2.10; need a Store that is a FeedStore
	Store       Store  // persistent; required
	Now         func() time.Time
	Debounce, Interval, SyncTimeout       time.Duration // shared sync
	QueryTimeout, BlobTimeout, BlobIdle   time.Duration // BlobTimeout: one blob attempt; BlobIdle: between its chunks (2.9)
	RequestTimeout                        time.Duration // first message of a stream
	FeedSweep, FeedStall                  time.Duration // 2.10: age retention's period (1 min); a feed subscriber's untaken batch (30 s)
	// Authorize, if set, is asked for every request after Access admits it,
	// and again for every open subscription, log or feed subscription and channel
	// when the roster changes or Reauthorize is called (section 6). nil
	// allows; any error, AuthorizeTimeout passing, or a full queue refuses
	// (forbidden).
	Authorize        func(ctx context.Context, r AuthRequest) error
	AuthorizeTimeout time.Duration
	// Observers, called after the request ends; must not block. reason
	// is the error that refused it (an Authorize error, ErrTimeout, or a
	// limit's error); it never reaches the peer.
	OnRefused    func(peer keywire.Peer, request, code string, reason error)
	OnSubscribed func(peer keywire.Peer, name string)
}

type Kind uint8 // KindSubscribe, KindSubscribeLog, KindReadLog, KindCommand, KindReadOutcome, KindQuery, KindReadBlob, KindWriteBlob, KindOpenChannel, KindSubscribeFeed, KindReadFeed
type AuthRequest struct {
	Peer keywire.Peer // as the roster admits it now
	Kind Kind
	Name string // the collection, log, feed, command, query, blob, write prefix or channel; for ReadOutcome the command's name, or empty when the id is unknown
}

func Open(ctx context.Context, opts Options) (*State, error) // opens the store; shared collections closed
// Extension freezes registrations; Guests is set iff a collection or
// registration's Access holds Guests. Its Attach, called once by keywire.New after New has checked
// everything else, takes the key and role feed, discards what the role
// forbids, loads the shared indexes and opens them (2.6), so the State is
// ready when New returns; a second Attach fails. The State then watches
// the feed and stops when it ends.
func (s *State) Extension() keywire.Extension
func (s *State) Close() error

// Local reads and writes, owned and shared alike.
func (s *State) Update(ctx context.Context, fn func(Tx) error) error
func (s *State) Read(ctx context.Context, collection string, after uint64, limit, maxBytes int) (Page, error)
func (s *State) Get(ctx context.Context, collection, id string) (Row, bool, error)
func (s *State) Watch(ctx context.Context, collection string, from *Cursor) (*Subscription, error)

// Owned registrations, before Extension; an error after it or on a duplicate.
type CommandHandler func(ctx context.Context, call Call) error
type Call struct {
	Peer    keywire.Peer // Peer.Key and ID form the command key
	ID      [16]byte
	Name    string
	Payload []byte
	Tx      Tx
}
// SetResult sets the result an accepted command answers with, copying b;
// a later call replaces it. Past MaxCommandResult, or with a Store that
// keeps no results (not a ResultStore, 4.1), a non-empty b returns an
// error and the command fails (internal) whatever the handler returns;
// after the handler returned it returns an error and does nothing (2.4).
func (c Call) SetResult(b []byte) error
type Rejection struct{ Code, Message string }
func (s *State) Handle(name string, h CommandHandler, a Access, opts ...HandleOption) error // WithMaxPayload, WithAdmit, WithReadTimeout, WithDeadline
// An unlocked command's handler runs outside any transaction; it may call
// Update, whose commits no rejection or error undoes, and its outcome is
// recorded in a transaction of its own once it returned (2.4).
type UnlockedHandler func(ctx context.Context, call UnlockedCall) error
type UnlockedCall struct {
	Peer    keywire.Peer // Peer.Key and ID form the command key
	ID      [16]byte
	Name    string
	Payload []byte
}
func (c UnlockedCall) SetResult(b []byte) error // as Call.SetResult
func (s *State) HandleUnlocked(name string, h UnlockedHandler, a Access, opts ...HandleOption) error // as Handle; names shared with it
func (s *State) HandleQuery(name string, src QuerySource, a Access, opts ...HandleOption) error // Compressed, WithMaxPayload, WithAdmit, WithReadTimeout, WithDeadline
// Call makes a command or query from the State's own process, for a peer
// the application vouches for that has no connection (one it
// authenticated on another transport). Only a registration whose Access
// has Local may be called so; no connection ever has Local. Authorize is
// asked for peer, kind and name, then the cap, Admit and WithDeadline
// apply, as for a request from a connection; a command runs once per
// peer.Key and id and replays its outcome, a query runs within
// QueryTimeout. It answers the result, a *Rejection the handler or
// source gave, or a *Failure with the code a peer would be told.
func (s *State) Call(ctx context.Context, peer keywire.Peer, kind Kind, id [16]byte, name string, payload []byte) ([]byte, error) // KindCommand or KindQuery
func (s *State) HandleChannel(name string, h ChannelHandler, a Access, opts ...HandleOption) error // Compressed, WithMaxPayload, WithAdmit, WithReadTimeout, WithDeadline
func (s *State) HandleLogs(prefix string, src LogSource, a Access, opts ...HandleOption) error // Compressed
func (s *State) HandleBlobs(prefix string, src BlobSource, a Access, opts ...HandleOption) error // Compressed
type HandleOption func(*handleOptions) // an option a registration does not take fails it
func Compressed() HandleOption // the registration's answers go compressed (5.5)
// WithMaxPayload caps the registration's request payload (a command's or
// channel open's payload, a query's args) at n bytes: 1 to MaxPayload
// (MaxQueryArgs for a query), the default; any other n fails the
// registration. A request declaring more is answered too_large before any
// of its payload is read or allocated (5.1).
func WithMaxPayload(n int) HandleOption
// Admit is asked once a request passed Access, Authorize and the cap,
// with the payload's declared length, before any of the payload is read
// or allocated (5.1). What is then allocated is the whole message: the
// head (at most 96 + MaxName bytes), the payload and a trailer of at most
// MaxTrailer bytes. An error refuses the request: a *Rejection with its
// code and message, any other error internal. release, if not nil, is
// called exactly once: after the handler returns, a panic unwinding it
// included (a channel's once its handler returned), or once the request
// ends before its handler runs (its payload cut short or malformed, its
// connection lost, its context ended); never before the handler returned,
// whatever ended its context, a refusal of the request (section 6)
// included. A release returned with an error is called at once.
type Admit func(ctx context.Context, peer keywire.Peer, route string, declaredLen int) (release func(), err error)
func WithAdmit(f Admit) HandleOption
// WithReadTimeout bounds the read of the registration's request payload
// at d, from the admission (once the checks and the cap passed, without
// WithAdmit) to the message's last byte, the payload's and any
// trailer's (5.1): 1 s to the State's
// RequestTimeout, inclusive, the default; any other d fails the
// registration. A payload not read in time ends the request as one cut
// short (5.1).
func WithReadTimeout(d time.Duration) HandleOption
// WithDeadline bounds each request of the registration at d from its
// admission (once Admit returned; once the checks and the cap passed,
// without WithAdmit) to its release: 1 s to 24 h, inclusive; absent by
// default, and then nothing changes. The deadline, admission plus d,
// bounds the payload's read (with the read timeout, whichever ends
// first), every wait before the handler starts, the handler, whose ctx
// carries it (ctx.Deadline tells it; a query's ctx ends at the earlier of
// it and QueryTimeout), and the sending of the answer, a failure's
// included: one not sent by the deadline is answered timeout (a
// command's only when known to have committed nothing, else reset with
// code 1). A request
// it ends before its handler starts is answered timeout, released once,
// its handler never run; a command only when nothing under its key can
// commit, its stream reset with code 1 otherwise (5.1). Once the handler
// runs: a query not answered by the deadline is answered timeout, as
// QueryTimeout answers; a command
// handler returning an error once it passed commits nothing and is
// answered timeout, while one returning nil commits, the commit not cut,
// and the answer of a command that committed but is not sent by the
// deadline is withheld (the stream reset with code 1, as a lost answer);
// a channel ends timeout, so the deadline caps its life. Release is
// still called once, after the handler returned and the answer was sent
// or the request failed, never early; the deadline ends at it: an
// answer's write blocked on flow control ends at the deadline, the
// stream reset with code 1. A refusal still ends the request at once
// (5.1).
func WithDeadline(d time.Duration) HandleOption
func (s *State) HandleBlobWrites(prefix string, sink BlobSink, a Access) error

// Sources: every one is handed the peer asking, of any role.
type RowView interface {
	ViewRows(ctx context.Context, peer keywire.Peer, collection string, after uint64, limit, maxBytes int) (Page, error)
}
type LogSource interface {
	ReadLog(ctx context.Context, peer keywire.Peer, log string, from uint64, limit, maxBytes int) (LogPage, error)
}
const MaxVariant = 64
const MaxBlobChunks = 65536 // chunks of one blob, a fixed protocol bound (2.9)
type BlobSource interface {
	// OpenBlob opens name, in the form variant names, for peer; false if
	// there is none.
	OpenBlob(ctx context.Context, peer keywire.Peer, name string, variant []byte) (BlobReader, bool, error)
}
// A BlobReader is used from one goroutine and closed once, on every path.
type BlobReader interface {
	Size() uint64
	Digest() [32]byte
	Hashes() [][32]byte // the hash list at the State's ChunkSize, ceil(Size/ChunkSize) hashes; asked once, before any byte is sent
	io.ReaderAt         // asked chunk by chunk, in order, from the offset the client asked
	io.Closer
}
type BlobSink interface {
	// BeginBlob starts, or takes up again, an upload of size bytes whose
	// digest is digest; a *Rejection refuses it.
	BeginBlob(ctx context.Context, peer keywire.Peer, prefix string, size uint64, digest [32]byte) (BlobUpload, error)
}
// keywire calls Held once, then WriteChunk for each chunk from Held on,
// then either Commit or Abort, never both, one call at a time.
type BlobUpload interface {
	Held() uint64                                                    // verified bytes kept from an earlier attempt: a chunk boundary
	WriteChunk(ctx context.Context, index uint64, data []byte) error // a verified chunk; data valid only for the call
	Commit(ctx context.Context, hashes [][32]byte) (string, error)   // every chunk verified; names the blob; hashes valid only for the call
	Abort(ctx context.Context)                                       // the attempt ended without Commit; what is kept is the sink's
}
// HashBlob reads size bytes of r once, holding one page, and returns
// their digest and hash list; it refuses a chunkSize out of bounds or
// more than MaxBlobChunks chunks before reading.
func HashBlob(ctx context.Context, r io.ReaderAt, size uint64, chunkSize int) (digest [32]byte, hashes [][32]byte, err error)
func BlobDigest(hashes [][32]byte) [32]byte // SHA-256 of hashes, concatenated
const MinChunkSize, MaxChunkSize = 64 << 10, 16 << 20
func (s *State) Reauthorize(ctx context.Context) error         // invalidates the check of every open stream and every request whose answer is still to go; returns once each has passed a check or ended (section 6)
func (s *State) LogChanged(log string)  // wakes the log's subscribers
func (s *State) ViewsChanged()           // wakes every subscription, of rows and logs, to read again

type MemLogsLimits struct{ Logs, Entries, Bytes int }
func NewMemLogs(l MemLogsLimits, changed func(log string)) (*MemLogs, error)

// Feeds (2.10).
type Feed struct {
	Name       string // exact; or a prefix if Prefix (longest matching wins)
	Prefix     bool
	Access     Access // required: who may read; NoPeers for local use only
	// Filter decides on this Node whether peer sees e: asked for each
	// entry each reader is about to be sent, on the reader's goroutine,
	// outside the State's locks; quick, never blocking. nil shows all.
	Filter     func(peer keywire.Peer, feed string, e FeedEntry) bool
	MaxEntries int           // kept: 0 takes DefaultFeedEntries (10000); 1 to 2^31-1
	MaxAge     time.Duration // 0: no age limit; else at least 1 s
	Compress   bool          // 5.5
}
const DefaultFeedEntries = 10000
type FeedEntry struct {
	Seq    uint64 // 1 to 2^63-1, one more than the entry before
	TimeMs uint64 // Unix ms at the append, never below the entry before
	Data   []byte
}
type FeedCursor struct {
	Epoch [16]byte
	Seq   uint64 // every entry up to it read or withheld
}
type FeedBatch struct {
	Reset   bool   // the cursor's feed is gone: drop what is held; entries from the start
	Missed  uint64 // entries trimmed past the cursor before it read them; entries from the start
	Synced  bool   // Cursor reaches the head as the Node read it
	Entries []FeedEntry
	Cursor  FeedCursor // to resume from
}
// Tx (4.1) appends, drops and reads the head: Append(feed, data) (FeedEntry, error),
// DropFeed(feed) error, FeedHead(feed) (FeedCursor, error).
// ReadFeed reads a feed on this Node, unfiltered: from nil starts at its
// start; limit 1 to PageEntries.
func (s *State) ReadFeed(ctx context.Context, feed string, from *FeedCursor, limit int) (FeedBatch, error)
// SubscribeFeed follows a feed on this Node, unfiltered, as a peer's
// subscription does: nil starts at its start, with a reset. Read by
// Next on the caller's goroutine; ends with ctx, Close (Next then returns
// ErrClosed) or the first error.
func (s *State) SubscribeFeed(ctx context.Context, feed string, from *FeedCursor) (*FeedSubscription, error)

// A client of another device's State: it opens one stream per request
// through its Opener and has no outbox; a request whose stream fails is
// not sent again.
type Opener interface {
	OpenExtensionStream(ctx context.Context, service byte) (*keywire.Stream, error)
}
func ForPeer(n *keywire.Network, key keywire.Key) Opener // n's best connection to key, per stream (keywire.Network.OpenExtensionStream)
type ClientOptions struct {
	Service        uint8  // DefaultService if 0
	Limits         Limits // bounds what it accepts; zero fields take defaults
	RequestTimeout time.Duration
}
func NewClient(c Opener, o ClientOptions) (*Client, error) // ForPeer(n, key), or a guest's *keywire.Conn to a Node
func (cl *Client) Info(ctx context.Context) (Info, error)
func (cl *Client) Command(ctx context.Context, id [16]byte, name string, payload []byte) error // nil, *Rejection, *Failure, ErrOutcomeUnknown
func (cl *Client) CommandResult(ctx context.Context, id [16]byte, name string, payload []byte) ([]byte, error) // Command, with the accepted command's result
func (cl *Client) Outcome(ctx context.Context, id [16]byte) (OutcomeStatus, error)             // 2.4, reading an outcome back
func (cl *Client) OutcomeResult(ctx context.Context, id [16]byte) (OutcomeStatus, []byte, error) // Outcome, with an accepted command's result
func (cl *Client) Query(ctx context.Context, name string, args []byte) ([]byte, error)
func (cl *Client) Subscribe(ctx context.Context, collection string, from *Cursor) (*Subscription, error)
func (cl *Client) SubscribeLog(ctx context.Context, log string, from LogFrom) (*LogSubscription, error)
func (cl *Client) ReadLog(ctx context.Context, log string, epoch [16]byte, before, limit uint64) (LogBatch, error) // pages collected, in log order
// SubscribeFeed follows a feed from from (nil: its start, with a reset),
// on any connection to the Node, a forwarded one included; a Node of a
// release without feeds resets the stream (5.6). ReadFeed reads
// one batch, looking at at most limit entries (1 to PageEntries).
func (cl *Client) SubscribeFeed(ctx context.Context, feed string, from *FeedCursor) (*FeedSubscription, error)
func (cl *Client) ReadFeed(ctx context.Context, feed string, from *FeedCursor, limit int) (FeedBatch, error)
// ReadBlob writes the blob to w from o.From, one Write per verified
// chunk. On an error the BlobInfo tells where to resume: Next is the
// chunk boundary after the last chunk w took, and Digest the blob's (o.From
// as given if the error came before the Node told them).
func (cl *Client) ReadBlob(ctx context.Context, name string, w io.Writer, o BlobRead) (BlobInfo, error)
// WriteBlob hashes size bytes of r, then sends the blob from the sink's
// Held on; called again with the same bytes after a cut, it resumes.
func (cl *Client) WriteBlob(ctx context.Context, prefix string, r io.ReaderAt, size uint64) (string, error)
func (cl *Client) OpenChannel(ctx context.Context, name string, payload []byte) (Channel, error)

type BlobRead struct {
	Variant []byte   // at most MaxVariant; nil for the blob as kept
	From    BlobInfo // zero for the whole blob; to resume, the BlobInfo an earlier read returned
	MaxSize uint64   // larger blobs fail too_large before any byte; 0 takes the client's MaxBlob, more is an error
}
type BlobInfo struct {
	Size   uint64
	Digest [32]byte
	Next   uint64 // where the bytes w took end: Size once read whole
}

func (s *Subscription) Next(ctx context.Context) (Batch, error) // Batch{Reset, Synced, Rows, Cursor}
func (s *Subscription) Close() error
func (ls *LogSubscription) Next(ctx context.Context) (LogBatch, error) // LogBatch{Reset, Synced, Epoch, Offset, Entries}
func (ls *LogSubscription) Close() error
// An error ends a feed subscription: ErrFeedStalled (wrapped) when the
// Node cut it off after FeedStall; subscribe again from Cursor.
func (fs *FeedSubscription) Next(ctx context.Context) (FeedBatch, error)
func (fs *FeedSubscription) Cursor() (FeedCursor, bool)
func (fs *FeedSubscription) Close() error
var ErrFeedStalled error

type OutcomeState uint8

const (
	OutcomeUnknown OutcomeState = iota // nothing recorded or in flight under the key now
	OutcomePending                     // a reservation is held: the command is in flight
	OutcomeAccepted
	OutcomeRejected
)

type OutcomeStatus struct {
	Epoch    [16]byte     // the Node's outcome_epoch now
	State    OutcomeState
	Digest   [32]byte // Accepted and Rejected
	Code     string   // Rejected
	Message  string
}

type Info struct {
	Version      uint32
	FrameBound   int
	OutcomeEpoch [16]byte
	Limits       Limits // those the wire carries (5.2)
}

var ErrFull, ErrNotFound, ErrForbidden, ErrOutcomeUnknown, ErrInvalidExchange error
var ErrNotReady error                 // a shared collection before attach (2.6)
var ErrIndeterminate, ErrStopped error // 4.1
type Failure struct {
	Code, Message string
	Supported     []uint32 // with Code "version": the versions the Node speaks (5.1)
}

// In package keywire (mux.md).
type Attachment struct {
	Self Key
	Role *RoleFeed // this device's own role, from the roster the Network admits by
}
// Extension.Attach is: Attach func(a Attachment) error

// RoleFeed is one extension's view of the device's own role. The Network
// makes one per extension before calling Attach, so no change after
// attach is missed; it lives until the Network closes.
type RoleFeed struct{ /* ... */ }
type RoleState struct {
	Role          Role   // RoleOwner, RoleMember, RoleNone
	Generation    uint64 // 1 at attach; rises on every change of this device's role; at most 2^53-1
	OwnerSince    uint64 // generation it last became an owner; 0 if never
	AdmittedSince uint64 // generation it last became admitted; 0 if never
	Roster        uint64 // 1 at attach; rises by one on every change to which devices the roster admits, or in what role (mux.md); at most 2^53-1
	Closed        bool   // the feed has ended (2.6); final
}
// State may be called from any goroutine, any number of times.
func (f *RoleFeed) State() RoleState
// Changed is for the one extension attached with the feed; a second
// receiver would steal its signals. It has capacity 1: each role change,
// and each rise of Roster, is a non-blocking send after the count rises, so signals coalesce and a
// reader that calls State after receiving sees at least that change. It is
// closed, after State().Closed is set, when the feed ends: the Network
// closes, New fails after making it, or Generation or Roster would pass
// its bound.
func (f *RoleFeed) Changed() <-chan struct{}
```

Initialization, no cycle: the State is opened first, its extension is
passed to `New`, and `New` attaches it.

```go
st, err := state.Open(ctx, state.Options{Store: store, Collections: cols})
if err != nil { return err }
defer st.Close()
nw, err := keywire.New(keywire.Config{ /* key, roster, ... */
	Extensions: []keywire.Extension{st.Extension()}})
if err != nil { return err } // includes Attach's error; st has then stopped
defer nw.Close()
```

`New` checks the whole Config first and attaches nothing if any of it is
invalid. It then registers its roster watch, makes every feed from the
roster under the same lock the watch updates it with (so no change falls
between the snapshot and the watch; no extension callback is ever called
while that lock is held), and attaches the extensions in
order, last. If an Attach fails, `New` ends every feed it made, which
stops the States already attached, drops the roster watch, and returns
the error; nothing it started outlives it. A State whose Network failed
to construct must be closed and opened again to be used with another.

In Go a zero field takes its default and every bound excludes zero, so a
zero is never a setting; a negative or out-of-bound value fails `Open`
(section 7). `Access` is the exception: it has no default. An owned
collection, and every `Handle*` registration, must state it; zero fails
`Open` or the registration, as does `NoPeers` combined with another bit
or given to a registration (a registration nobody may call is not made).
A shared collection's Access must be zero: its reach is `Participants`. `Tx.Put` copies its data; the Go client sends a request's
buffers before returning and keeps none. `Get` of an owned persistent row
reads in a store transaction that writes nothing, serialized with updates;
`Read` and `Watch` read pages concurrently. `ClientOptions.RequestTimeout`
bounds opening each request's stream; the call's context bounds the rest.
A shared collection serves no subscription to another device (`not_found`):
every participant holds it whole. An unregistered query or channel is
`forbidden` to a guest and `not_found` to a device, as a command is
`forbidden` and `unknown_command`. A source's `*Rejection` is told as a
`Failure` of its code. A channel handler's context also ends once the
peer ends its side.

### 3.2 TypeScript (`@openvandra/keywire/state`)

```ts
export const DEFAULT_SERVICE = 16;

export interface StateOptions {
  service?: number;                       // 16
  limits?: Partial<StateLimits>;
  collections: CollectionSpec[];          // shared collections; owned names are not declared on a client
  store?: Store;                          // memoryStore() if absent
  nowMs?: () => number;
  debounceMs?: number;                    // 500
  intervalMs?: number;                    // 600_000
  syncTimeoutMs?: number;                 // 10_000
  requestTimeoutMs?: number;              // 10_000
  maxPendingCommands?: number;            // 256
  maxPendingBytes?: number;               // 16 MiB
  maxRemotes?: number;                    // 64
  maxMirrors?: number;                    // 64, per Remote
  maxLogs?: number;                       // 64, log subscriptions per Remote
  maxFeeds?: number;                      // 64, feed subscriptions per Remote (2.10)
  mirrorRows?: number;                    // 65_536, per mirror
  mirrorBytes?: number;                   // 64 MiB, per mirror
  maxQuerying?: number;                   // 4
  maxWaitingQueries?: number;             // 256
  maxReading?: number;                    // 2, blob reads at once per Remote
  maxWaitingReads?: number;               // 256
  maxWriting?: number;                    // 2, blob writes at once per Remote
  maxWaitingWrites?: number;              // 256
  maxWaitingUpdates?: number;             // 256
  connectWaitMs?: number;                 // 30_000
}

export interface CollectionSpec {
  name: string;
  participants?: "owners" | "admitted";   // "owners"
  limits?: Partial<SharedLimits>;
  allow?: (writer: Uint8Array, id: string) => boolean;
  compress?: boolean;                       // sync batches of it compressed (5.5); never for secrets
}

export class State {
  static open(opts: StateOptions): Promise<State>; // the only constructor; opens the store, shared collections closed
  extension(): Extension;                 // its attach takes key and role feed; once; loads in the background
  ready(): Promise<void>;                 // resolves when the first open completes (2.6); rejects with Stopped if the State stops or closes first
  // shared, local
  update(fn: (tx: Tx) => void): Promise<void>; // fn is synchronous; resolves once the store kept it
  get(collection: string, id: string): Row | undefined;
  rows(collection: string): IterableIterator<Row>;
  watch(collection: string, onChange: (c: RowChanges) => void): Unsubscribe;
  synced(collection: string): boolean;
  // owned, remote
  node(key: Uint8Array): Remote;                       // the open Remote for that Node, made if none
  guest(connect: () => Promise<GuestConn>, opts?: GuestOptions): Remote; // a new Remote on a guest's links
  close(): Promise<void>;                              // waits for updates in flight, then closes the store
}

export interface Tx {
  get(collection: string, id: string): Uint8Array | undefined; // live rows, own writes seen
  put(collection: string, id: string, data: Uint8Array): void;
  delete(collection: string, id: string): void;
}

export interface GuestOptions {
  backoff?: { minMs?: number; maxMs?: number }; // 250 ms doubling to 30 s, jittered
  onError?: (error: unknown) => void;     // each failed attempt to connect, with what connect threw
}
export type RemoteState = "connected" | "waiting" | "closed";
export class Remote {
  readonly state: RemoteState;
  readonly error: unknown;                // why it closed itself (a guest's share ended); while open, a Failure{version} from the Node (3.2); else undefined
  watch(f: (state: RemoteState) => void): Unsubscribe; // now, then each change; "closed" last; at most 64
  wake(): void;                           // a guest Remote waiting out its backoff tries now, from minMs again
  watchPending(f: (pending: PendingCommand[]) => void | Promise<void>): Unsubscribe; // 2.4; at most 16
  info(): NodeInfo | undefined;           // from Info on the current link
  mirror(collection: string, onChange?: (c: RowChanges) => void, copy?: MirrorCopy): Mirror;
  log(name: string, handler: LogHandler, opts?: LogOptions): LogSubscription;
  readLog(log: string, epoch: Uint8Array, before: bigint, limit: number): Promise<LogRange>; // pages collected, in log order
  // feed follows a feed (2.10) from its start (a reset) or after opts.from,
  // resuming from its cursor on every new link and after the Node cut it
  // off for stalling (code 3: handler.stalled, then again after 1 s). A
  // Failure (forbidden, not_found) ends it in error, as a log's; so does a
  // Node of a release without feeds, which resets the request as malformed
  // (code 0): InvalidExchange.
  feed(name: string, handler: FeedHandler, opts?: { from?: FeedCursor }): FeedSubscription;
  // readFeed reads one batch after from (undefined: from the start),
  // looking at at most limit entries, 1 to limits.pageEntries; fails while
  // there is no link.
  readFeed(feed: string, from: FeedCursor | undefined, limit: number): Promise<FeedBatch>;
  readBlob(name: string, opts?: ReadBlobOptions): Promise<BlobRead>; // resolves once the head and hash list are verified
  writeBlob(prefix: string, source: Blob | BlobStreamSource): Promise<string>; // source kept by reference, not copied
  query(name: string, args: Uint8Array, opts?: { signal?: AbortSignal }): Promise<Uint8Array>; // abort: below
  openChannel(name: string, payload: Uint8Array, opts?: { signal?: AbortSignal }): Promise<Channel>; // abort: below
  command(name: string, payload?: Uint8Array, opts?: { signal?: AbortSignal }): Promise<CommandOutcome>;
  outcome(id: Uint8Array): Promise<OutcomeStatus>; // 2.4, reading an outcome back; does not touch the outbox
  resume(p: PendingCommand, opts?: { signal?: AbortSignal }): Promise<CommandOutcome>; // checked like a new one
  pendingCommands(): PendingCommand[];    // copies, at most maxPendingCommands
  withdraw(id: Uint8Array): void;
  close(): void;                          // ends its mirrors, logs and outbox; frees its slot
}

// Aborting a query's or channel open's signal (before the channel is
// open) rejects with the signal's reason. Already aborted at the call:
// nothing is copied, queued or opened. Later, while it waits for its turn,
// for a link, to be written or for its answer: it leaves its queue, the
// stream if one is open is reset, the library's copy of args or payload
// is zeroed and every reference to it dropped, and an answer, or a
// channel, that comes after is discarded (a channel abandoned), never
// delivered. Once args or payload were written the Node may still run the
// query or start the channel's handler: abort promises only that this
// device holds no copy and delivers no result. Each call holds exactly
// one listener on the signal, whatever it waits for (its waits observe
// an internal signal), removed on every settle path. Without a
// signal both behave as they always have. Every copy the library takes
// of bytes, a caller's or its own, is of the bytes themselves, whatever
// the view (a Node Buffer's slice would share them).
//
// With a signal or without, the library drops its copy of a query's args
// or a channel open's payload when the call ends, on every path: zeroed
// and every reference dropped once the query is answered, fails or is
// aborted, and once a channel open is refused, fails or is aborted, or,
// opened, before the channel is handed out. While a query is asked again
// (busy, a lost link) the copy is kept for it. A command's copy is the
// outbox's (2.4). The frames already handed to the transport are not the
// library's to zero: the encoded message and what the transport holds of
// it are outside this promise.

export interface ReadBlobOptions {
  variant?: Uint8Array;                   // at most MAX_VARIANT (64) bytes
  from?: { offset: number; digest: Uint8Array }; // resume: a chunk boundary of the blob with that digest
  maxSize?: number;                       // 1 to limits.maxBlob; limits.maxBlob if absent
}
export interface BlobRead {
  readonly size: number;
  readonly digest: Uint8Array;            // 32 bytes
  readonly from: number;
  // Each chunk of the stream is one whole verified blob chunk, from `from`
  // on. It errors with a Failure; cancelling it ends the read.
  readonly stream: ReadableStream<Uint8Array>;
}
export interface BlobStreamSource {
  readonly size: number;                  // 0 to limits.maxBlob
  // open returns the bytes from offset, a chunk boundary, to the end, in
  // pieces of at most limits.chunkSize bytes (a larger one fails the write
  // with a RangeError). It is called again for each pass: once from 0 to
  // hash, then from the Node's Held on each attempt.
  open(offset: number): ReadableStream<Uint8Array>;
}
export interface FeedCursor { epoch: Uint8Array; seq: bigint }  // seq 0 to 2^63-1, else RangeError
export interface FeedEntry { seq: bigint; timeMs: number; data: Uint8Array }
export interface FeedBatch { reset: boolean; missed: bigint; synced: boolean; entries: FeedEntry[]; cursor: FeedCursor }
export interface FeedHandler {
  reset?(epoch: Uint8Array): void;        // drop what was held; entries follow from the start
  // every batch, after reset if it is one; entries may be empty (the
  // first batch, or only news: missed, synced, a cursor past withheld ones)
  entries(entries: FeedEntry[], cursor: FeedCursor, info: { missed: bigint; synced: boolean }): void;
  stalled?(): void;                       // cut off after FeedStall; it resumes on its own
}
export class FeedSubscription {           // feed, cursor (a copy), stalls, error, close()
}
export interface LogHandler {
  reset?(offset: bigint, epoch: Uint8Array): void;      // drop what was held; the log goes on from offset
  entries(offset: bigint, entries: Uint8Array[], synced: boolean): void; // empty only when synced
}
export interface PendingCommand {
  id: Uint8Array; name: string; payload: Uint8Array;
  sinceMs: number; epoch?: Uint8Array;    // epoch: outcome_epoch it was first sent under
}
// In the core (mux.md): Extension.attach(a: Attachment): void.
export interface Attachment { self: Uint8Array; role: RoleFeed }
export interface RoleState {
  role: "owner" | "member" | "none";
  generation: number; ownerSince: number; admittedSince: number; roster: number; // as Go's RoleState; at most 2^53-1
  closed: boolean;                         // the feed has ended (2.6); final
}
export interface RoleFeed {                // one per extension, made before attach
  state(): RoleState;
  // onChange calls f after each change (coalesced: at most one call queued
  // per listener); at most 16 listeners per feed, one more throws
  // RangeError; the returned function removes it. When the feed ends (the
  // Client closes, its constructor fails after making the feed, or the
  // generation or roster count would pass its bound) each listener is called a last time
  // with state().closed true, then all are removed; onChange on an ended
  // feed throws.
  onChange(f: () => void): () => void;
}
export class Mirror {          // get, rows, size, synced, live, copy(): MirrorCopy | undefined, close()
}
// result: always set on an outcome read from a Node (empty for none); a value built by hand may omit it
export type CommandOutcome = { accepted: true; result?: Uint8Array } | { accepted: false; code: string; message: string };
export type OutcomeStatus = { epoch: Uint8Array } & (
  | { state: "accepted"; digest: Uint8Array; result?: Uint8Array }
  | { state: "rejected"; digest: Uint8Array; code: string; message: string }
  | { state: "pending" } | { state: "unknown" });
export interface Row { id: string; version: bigint; data: Uint8Array; deleted: boolean; stamp?: Stamp }
export interface RowChanges { upserted: Row[]; removed: string[] }
export interface MirrorCopy { node: Uint8Array; collection: string; epoch: Uint8Array; seq: bigint; rows: Row[] }

// Stores keep shared collections only.
export interface Store {
  // load returns the rows of collection; it refuses (throws StateFull) more
  // than maxEntries rows or maxBytes of ids and data before holding them.
  load(collection: string, maxEntries: number, maxBytes: number): Promise<StoredRow[]>;
  // write keeps every change or none.
  write(changes: StoreChange[]): Promise<void>;
  close(): Promise<void>;
}
export interface StoredRow { id: string; data: Uint8Array; deleted: boolean; stamp: Stamp }
export type StoreChange =
  | { collection: string; put: StoredRow }
  | { collection: string; purge: string }
  | { collection: string; discard: true };   // every row, locally, no tombstones

export class Failure extends Error { // the Node's, or "unreachable", "short", "digest", "corrupt", "changed" locally
  readonly code: string;
  readonly supported?: number[];        // with code "version": the versions the Node speaks (5.1)
}
export class TooManyPending extends Error {}
export class Uncertain extends Error { readonly id: Uint8Array }
export class StateFull extends Error {}
export class Indeterminate extends Error {} // a store write that may or may not have kept its changes
export class Stopped extends Error {}       // a State that stopped or closed, a Remote closed
export class NotReady extends Error {}      // a shared collection before its first open
export class Forbidden extends Error {}     // a collection the role forbids, a write allow refuses
export class InvalidExchange extends Error {}
export function stateLimits(given?: Partial<StateLimits>): StateLimits; // throws RangeError out of bounds
export function frameBound(limits: StateLimits, collections: CollectionSpec[]): number;
export function memoryStore(): Store;
export function indexedDBStore(name: string): Store;
// open(place) opens the store under test at place, a name each case gives
// its own; survivesReopen checks nothing unless persistent.
export function storeConformance(
  open: (place: string) => Promise<Store>, opts?: { persistent?: boolean },
): Record<string, () => Promise<void>>;
```

`Mirror` and `LogSubscription` carry `error`, set once the Node refused
them (a `Failure`) or a mirror passed its limits (`StateFull`); they then
stop. `Remote.key` is the Node's key for a Remote from `node()`;
`LogRange` carries the log's epoch. A TypeScript State answers every owned
request it is sent with `Failure{forbidden}`, as a Go member does.
`maxQuerying`, `maxReading` and `maxWriting` are bounded 1 to 1024: a
client cannot know a Node's Querying, Reading and Writing, so it keeps
below them only by choosing to.

**Blobs.** A blob read or write holds one of its Remote's maxReading or
maxWriting slots from its first attempt until it settles, through every
attempt. A call that finds every slot taken waits, holding only its
arguments; past maxWaitingReads or maxWaitingWrites waiting, it fails
`busy`.

- `readBlob` resolves once the Node's head and hash list are verified. It
  rejects with the Node's `Failure` (`not_found`, `too_large`,
  `chunk_size`, `changed`, …) or a local one (`digest`).
- The stream is pull-based. It reads the next chunk from the Node only
  when its queue is empty, so a read holds at most two chunks: one queued
  and one being received.
- On a lost link, the read is asked again over the next link from the
  first chunk not yet queued, with its digest. It retries as other
  requests do. A blob changed meanwhile errors the stream with
  `changed`; a chunk that does not match its hash errors it with
  `corrupt`.
- `writeBlob` keeps its source by reference. A `Blob` (a `File` too) is
  immutable and is read with `slice`; a `BlobStreamSource` is opened when
  its bytes are needed, and its pieces are at most a chunk each, so a
  write holds the chunk it fills and at most one piece beside it.
- `Remote.close()` ends the blob reads and writes in progress too: a read
  waiting for its consumer is woken and its stream fails with `Stopped`;
  a write hashing or sending has its source reader cancelled and its
  stream reset, fails with `Stopped`, and no further attempt starts.
- Once it has a slot, `writeBlob` hashes the source once and keeps the
  hash list until the call settles. Each attempt reads the source again
  from the Node's Held and checks every chunk against the list before
  sending it. A source that changed fails `changed` locally, before the
  changed chunk is sent. A lost link is retried as other requests are,
  and the next attempt sends nothing the sink holds.

Initialization:

```ts
const st = await State.open({ store: indexedDBStore("app"), collections });
const client = new Client({ /* key, roster, ... */ extensions: [st.extension()] });
await st.ready();
```

The Client constructor checks every option first and attaches nothing
if one is invalid; it watches the roster and makes the feeds from it with
no gap, then attaches the extensions in order, last. If an `attach`
throws, it ends every feed it made (stopping the States already
attached, whose `ready()` rejects), stops watching, and throws. Until
`ready()` resolves, the State refuses incoming shared streams and opens
its own exchanges once ready (2.6).

In TypeScript an absent option takes its default and `0` is a value,
checked against its bound. `update` runs `fn` on the in-memory replica,
stages copies of its writes (bounded by TxRows and TxBytes), writes them
with one `Store.write`, then applies them and notifies watchers; if the write
fails nothing is applied. Updates and merges run one at a time; at most
maxWaitingUpdates wait, past which `update` fails with `StateFull`.

Reconnection is the core's: a `Remote` from `node()` uses whatever link
the Client holds to that Node and restarts its subscriptions and outbox on
each new one. Only `guest()` dials and backs off itself (250 ms doubling to
30 s, jittered), as a guest has no Client. Each failed attempt goes to
`onError` first. `KeywireError` "share-ended" closes the Remote and sets
`error`. An invalid `Info` exchange, including a frame bound above the
local limit, closes a member or guest Remote with `error` set to
`InvalidExchange` unless another usable link already serves it. A guest
also receives this error through `onError`. An interrupted stream before
a complete answer is retried. Any other failure
is retried, and giving up on it (after so many, or on a code of its own
choosing) is the application's: it closes the Remote, as from `onError`.
`wake()` cuts a backoff short, for a user's "retry now".

**A Node of another version** (5.1) answers the Remote's `Info`
with `Failure{version, supported}`. The Remote does not close.

- The link counts as failed: the Remote stays "waiting", and `error` holds
  that `Failure`, with its `code` and `supported`.
- A guest Remote hands the Failure to `onError` and dials again on its
  backoff. A Remote from `node()` asks `Info` again on the same backoff
  (250 ms doubling to 30 s, jittered), on that link or the next.
- Its mirrors, log subscriptions and outbox wait as they do with no link.
  A request made meanwhile fails with that `Failure`.
- `error` returns to undefined once a link's `Info` succeeds.
- Giving up is the application's choice: it closes the Remote.

`Remote.watch` tells the state at once and after each change: "connected"
once the Node told of itself on a link, "waiting" when that link is lost,
"closed" once, last, after which every watcher is dropped. At most 64
watch one Remote; more throws `RangeError`. What a watcher throws is
dropped, and the others are still told.

**Remotes.** A State holds at most maxRemotes open Remotes; one more
throws `StateFull`. `node(key)` returns the open Remote for that key if
there is one, so a Node has at most one; each `guest()` makes a new one.
A Remote owns its mirrors (at most maxMirrors), log subscriptions (at most
maxLogs), feed subscriptions (at most maxFeeds) and outbox. While it has no link they wait holding only their
rows and pending commands, all within those bounds, and resume on the next
link. `Remote.close()` ends them all (pending commands: withdrawn if never
sent, else `Uncertain`) and frees the slot; `State.close()` closes every
Remote. A store write throwing `Indeterminate` stops the State as in 4.1.

**Copies.** Everything accepted for later is copied into storage the
State bounds: command payloads, update writes, query arguments while they
wait, a blob read's variant and digest, and the rows of a mirror copy as
it is imported. A small view never keeps a large caller buffer alive. A
blob write's source is the exception: it is kept by reference and read
when needed (above), since a blob may be larger than any bound on held
memory.

**Mirrors.** A `Remote` holds at most maxMirrors mirrors, each at most
mirrorRows rows and mirrorBytes bytes of ids and data; a batch that would
pass them fails the mirror (`StateFull`) and ends its subscription. During
a reset, held rows not yet re-sent count too. `copy()` returns undefined
unless the mirror is synced and outside a reset; the copy is consistent
(rows as of its cursor). A mirror started from a copy checks it before
holding any row: its node and collection must match, its epoch be 16
bytes, every row valid, and the rows within the mirror limits; otherwise
it fails with `RangeError`.

## 4. Stores

### 4.1 Go contract

A Store keeps rows and outcomes and holds no policy: modes, tombstone
counts, retention, clocks and outcome age are the State's, which calls the
store accordingly. Applications see only `Tx`.

```go
// Store persists rows and command outcomes. Update calls are serialized by
// the State; reads may run concurrently with them.
type Store interface {
	// Open returns the store's epoch, creating it if new.
	Open(ctx context.Context) (epoch [16]byte, err error)
	// Update returns nil once committed; fn's error, or any other failed
	// commit, keeps nothing; an error wrapping ErrIndeterminate means the
	// commit may or may not have happened.
	Update(ctx context.Context, fn func(StoreTx) error) error
	// ReadRows returns rows of collection with version > after, in version
	// order, from one committed snapshot: at most limit, and stopping before
	// ids and data exceed maxBytes, but at least one if any. Tombstones
	// included.
	ReadRows(ctx context.Context, collection string, after uint64, limit, maxBytes int) (Page, error)
	// Outcome reads key's recorded outcome from one committed snapshot,
	// writing nothing. It never waits for an Update in progress: it sees
	// the state before that Update commits, or after, never part of it.
	Outcome(ctx context.Context, key CommandKey) (Outcome, bool, error)
	Close() error
}

type StoreTx interface {
	Get(collection, id string) (Row, bool, error)   // tombstones included; own writes seen
	Put(collection string, r Row) (uint64, error)   // assigns and returns the next version; r.Version ignored
	Purge(collection, id string) error              // drops a tombstone; floor = max(floor, its version)
	Discard(collection string) error                // drops every row locally, no tombstones; head = floor = head+1
	Drop(collection string) error                   // removes the collection whole, no tombstones; head = drop floor = head+1; nothing if not held
	Tombstones(collection string) (int, error)      // tombstones held
	OldestTombstone(collection string) (string, bool, error) // lowest version
	Outcome(key CommandKey) (Outcome, bool, error)
	PutOutcome(key CommandKey, o Outcome) error
	Outcomes() (int, error)                          // outcomes held
	DropOutcomes(before uint64, max int) (int, error) // at most max with At < before, oldest first
	DropAllOutcomes() error
	OutcomeMeta() (OutcomeMeta, bool, error)
	SetOutcomeMeta(m OutcomeMeta) error
}

type OutcomeMeta struct {
	Epoch      [16]byte // outcome_epoch
	StoreEpoch [16]byte // the store epoch it was drawn for
	Clock      uint64   // outcome clock, ms
	AgeMs      uint64   // OutcomeAge last served under
}

type Page struct {
	Epoch       [16]byte
	Floor, Head uint64
	Rows        []Row
	More        bool
}

type Row struct {
	ID      string
	Version uint64
	Data    []byte
	Deleted bool
	Stamp   Stamp // zero for owned rows
}
type Stamp struct {
	TimeMs  uint64
	Counter uint32
	Writer  keywire.Key
}

type CommandKey struct {
	Peer keywire.Key
	ID   [16]byte
}
type Outcome struct {
	Name     string // the command's name, for read-back authorization (2.4)
	Digest   [32]byte
	Rejected bool
	Code     string
	Message  string
	At       uint64 // outcome clock, ms
}

// Tx is what Update and command handlers get.
type Tx interface {
	Get(collection, id string) ([]byte, bool, error) // live rows only, own writes seen
	Put(collection, id string, data []byte) error    // ErrFull past TxRows or TxBytes
	Delete(collection, id string) error
	// Drop removes an owned collection whole: its rows, tombstones and
	// place among the store's collections. ErrForbidden on a shared one;
	// nothing on one the store does not hold. Not bound by TxRows or
	// TxBytes.
	Drop(collection string) error
	// Append appends data, copied, to a declared feed at its next number;
	// it commits with the update or not at all, retention trims the feed
	// in the same transaction, and subscribers learn of it once committed.
	// It counts toward TxRows as a row and TxBytes as its data. DropFeed
	// removes a declared feed whole (a row and its name's bytes).
	Append(feed string, data []byte) (FeedEntry, error)
	DropFeed(feed string) error
	// FeedHead is a declared feed's cursor at its head, own writes seen:
	// its epoch and last number appended (0 if not held). A read, not
	// bound by TxRows or TxBytes; it holds only if the update commits.
	FeedHead(feed string) (FeedCursor, error)
	// Native returns the store's own transaction handle (below), or nil
	// if the store has none. Valid only until the function given the Tx
	// returns.
	Native() any
}

// NativeTx returns tx's native handle as T, if the store has one of
// that type: state.NativeTx[*sqlitestore.Tx](call.Tx).
func NativeTx[T any](tx Tx) (T, bool)
```

**Feeds.** A store keeping feeds (2.10) is a `FeedStore`, its
transactions `FeedStoreTx`s; a State declaring a feed fails Open on a
store that is not one. The store holds no policy: retention and clocks
are the State's.

```go
type FeedStore interface {
	Store
	// ReadFeed returns the entries of feed with Seq > after, ascending,
	// from one committed snapshot, with its meta: at most limit, stopping
	// before their data exceeds maxBytes, at least one if any. It never
	// waits for an Update in progress. A feed not held reads as a zero
	// FeedMeta with Start 1.
	ReadFeed(ctx context.Context, feed string, after uint64, limit, maxBytes int) (FeedPage, error)
}
type FeedStoreTx interface {
	StoreTx
	AppendFeed(feed string, data []byte, nowMs uint64) (FeedEntry, error) // Seq Head+1, TimeMs max(nowMs, LastMs); creates the feed with a new Nonce and Start 1 if not held; ErrFull past a limit or at 2^63-1
	TrimFeed(feed string, before, beforeMs uint64) (int, error)           // drops Seq < before and TimeMs < beforeMs (a prefix); Start rises past them
	DropFeed(feed string) error                                           // removes it whole; nothing if not held
	FeedMeta(feed string) (FeedMeta, bool, error)                         // as of the transaction's own writes
	Feeds(after string, limit int) ([]string, error)                      // names held, ascending, after after
}
type FeedMeta struct {
	Nonce       [16]byte // drawn at creation, again after a DropFeed
	Start, Head uint64   // Start = Head+1 when no entry is held
	LastMs      uint64
}
type FeedPage struct {
	FeedMeta
	Entries []FeedEntry
}
```

A feed counts toward the store's limits as a collection, and each entry
as a row of its data's bytes, exactly, so the store's Rows, Bytes and
Collections bound all feeds together: an append past one fails `ErrFull`,
a trim or drop gives the room back. Entries read back byte for byte;
meta, entries and nonce survive reopening a persistent store; an Update
that fails keeps none of its appends, trims or drops. `MemStore` and the
SQLite store keep feeds. The SQLite store keeps them in two tables of its
prefix, `feeds` (name, nonce, start, head, last time) and `entries`
(feed, seq, time, data; without rowid, keyed by feed and seq, indexed by
feed and time), created at Open if absent, within schema 1: a store
opened by a release without feeds keeps working, its counts including
the entries. In an Update it reads a feed's meta once and writes it once
at commit; a trim deletes by key range and sums the sizes it removes in
SQL, and `ReadFeed`, like `ReadRows`, reads the sizes of at most limit
entries before the page's entries, in one read transaction.

**Command results.** Keeping command results (2.4) is optional, so a
store written before them keeps compiling and working unchanged:

```go
type ResultStore interface {
	Store
	OutcomeResult(ctx context.Context, key CommandKey) (Outcome, []byte, bool, error) // Outcome with its result; nil for none
}
type ResultStoreTx interface {
	StoreTx
	OutcomeResult(key CommandKey) (Outcome, []byte, bool, error)
	PutOutcomeResult(key CommandKey, o Outcome, result []byte) error // PutOutcome recording result with o
	OutcomeResultBytes() (int, error)                                // the bytes of the results held
	DropOutcomeResults(before uint64, max int) (count, resultBytes int, err error) // DropOutcomes, with the bytes of the results dropped
}
```

The State finds them by type assertion, at Open, and keeps results only
if the Store is a `ResultStore` and its `StoreTx` a `ResultStoreTx`; a
store wrapping another must implement both to pass results through.
Otherwise a non-empty `SetResult` fails its command (2.4) and nothing
counts result bytes. A `ResultStoreTx` keeps a result with its outcome
byte for byte, in the same transaction, and counts the results' bytes:
read at Open for `storedBytes` (2.4); `PutOutcome` records an outcome
with no result, replacing any, and a replaced result no longer counts.
`MemStore` and the SQLite store keep results. The SQLite store keeps a
result in a `result` column of its outcomes table, NULL for none, which
Open adds to tables made before it, within schema 1: a release before
results opens the same tables and writes NULL, no result, as it names
its columns. `OutcomeResultBytes` sums the column in SQL, and
`DropOutcomeResults` sums what it deletes in the same transaction, by
the same oldest rows.

**Native transactions.** A store's `StoreTx` may also implement

```go
type NativeStoreTx interface {
	// Native returns a handle on the store's own transaction, the same
	// one for the whole Update.
	Native() any
	// SealNative ends the handle: every later call on it fails ErrTxDone.
	// The State calls it right after the function that got the Tx
	// returns (a command handler, or an Update's fn), before it records
	// the outcome or commits; the store calls it again before committing
	// in any case. It is idempotent and never fails.
	SealNative()
}
```

for the SQLite store, the handle is a `*sqlitestore.Tx` (below). Through it an
application writes its own records, in its own tables, atomically with
the rows and the command outcome:

- What is written through it commits with the update or not at all: an
  erroring `fn`, a handler's error or `*Rejection` (transaction A is
  discarded with everything written through it; B records the rejection
  alone), a failed commit, all keep none of it; `ErrIndeterminate` covers
  it as it covers the rows, and the State stops (above).
- A replayed command does not run its handler, so its native writes are
  made once with its outcome, and deduplicated for as long as that
  outcome is retained (OutcomeAge, MaxOutcomes, 2.4). Once the outcome
  has expired, or the outcome epoch changed, a resend under the same id
  runs the handler, and its native writes, again; an application that
  needs more keys its own records by the command key (`Call.Peer.Key`,
  `Call.ID`).
- Native writes are not rows: no versions, no sync, no notifications, no
  TxRows or TxBytes accounting. Their size is the store's and the
  application's to bound. A change subscribers must see is a `Tx.Put`;
  one peers see through their sources is followed by `ViewsChanged`.
- Live writes are still published, and watchers woken, only after the
  persistent commit (2.8), so nothing is seen of an update that a later
  failure undoes.
- The native transaction must not touch the store's own tables (the
  SQLite store's are named with its prefix): the State's indexes,
  versions and counts would no longer match them.
- The handle is borrowed and trusted. It is the store's to commit or roll
  back: the application must not end the transaction (the SQLite handle
  has no Commit or Rollback, and refuses transaction-control statements,
  below), must not use it from another goroutine than the one running
  the function, and must not keep it. The end of its life is enforced:
  the State calls `SealNative` as soon as the function that got the Tx
  returns, before it records the outcome or the store commits, and every
  later call on the handle fails `ErrTxDone`. Shared
  merges and the State's own transactions never expose it.

In TypeScript a store keeps shared collections only, and an IndexedDB
transaction commits when it has no request pending, so it cannot span
application code that awaits: there is no native transaction in
TypeScript in this version.

`ReadRows` of a shared collection at attach serves to load its index; the
library refuses a collection past its MaxEntries or MaxBytes before holding
more of it (`ErrFull` from Attach, which fails `New`).

Rules every store keeps: rows, stamps and outcomes read back byte for
byte; a tombstone is kept even for an id the store does not hold (a
shared deletion received before its row must survive a reopen; the State,
not the store, makes an owned deletion of nothing a no change); a write
replacing a row raises its version; the epoch and head survive reopening
a persistent store; a store restored from an older copy is a new store and
opens with a new epoch (its versions may repeat). Buffers are immutable
after handoff: the library does not change a slice after passing it to
`Put`, and a store does not change a slice after returning it. Inside each
write transaction, before it commits, the State purges an owned
collection's oldest tombstones past its Tombstones count, at most as many
as the transaction added, so compaction commits with the write or not at
all.

`Discard` consumes one version: head and floor both become the old head
plus one, so every cursor taken before it (even one exactly at the old
head) fails `floor <= seq` and resets to no rows. A head at the version
cap makes it fail `ErrFull`; for a role loss that stops the State (2.6).
After it commits the State wakes the collection's local watchers and
subscriptions.

`Drop` removes a collection whole: its rows and tombstones go, as with
`Discard`, and so does its entry among the store's collections, so it no
longer counts toward the store's Collections limit, and its rows and
bytes leave the Rows and Bytes counts, exactly. It is how an application
that creates owned collections per object under a prefix, with names it
may never reuse, keeps their number bounded: `Purge` and `Discard` leave
the collection counted.

- A collection the store does not hold (none of its rows, no entry) is
  left as it is: the store's `Drop` changes nothing and consumes no
  version.
- Otherwise it consumes one version without writing a tombstone: with
  v = head + 1, head and the store's drop floor both become v. The
  dropped collection, being no longer held, reads with floor v (2.1), and
  so does a collection of the same name created afterwards. Every cursor
  taken on it before the Drop (even one exactly at the old head) then
  fails `floor <= seq` and resets to no rows, even once the name is
  written again, so no reader keeps a dropped row; an application need
  not promise never to reuse a name. The price is store-wide: a cursor
  taken before the Drop on any collection the store did not hold then
  resets too, needlessly but with no rows lost.
- A head at the version cap makes it fail `ErrFull`, as `Discard`.
- The drop floor is persisted with the head (in the SQLite store, its
  metadata), so it survives reopening.
- The rows a `Drop` removes do not count toward TxRows and TxBytes; the
  `Drop` itself counts as one row and its collection name's bytes, even
  when it removes nothing, so the collections a transaction touches stay
  bounded (past either, `ErrFull`). Its cost is proportional to the rows
  it removes, and no store allocates for it
  in proportion to them beyond what `Discard` does (the SQLite store
  counts the removed rows and bytes in SQL, loading none). An
  application wanting small transactions `Delete`s rows in batches
  first; their tombstones stay until the `Drop`.

`Tx.Drop` is for owned collections, persistent or live (2.8): each class
has its own store, and the live store its own drop floor. On a shared
collection it fails `ErrForbidden`: a shared collection has no
authority, and its replicas converge row by row (2.6), so no participant
removes it whole for the others. In
the same transaction, rows of the collection written before the `Drop`
are gone, and rows written after it create the collection again. After
the update commits the State wakes the collection's local watchers and
subscriptions, as after `Discard`: they do not end, they see a reset
with no rows, and they follow the collection if it is written again.
Beyond what its stores hold, the State keeps per collection only the
wake-ups of the subscriptions and watchers open on it, released as they
end; the compaction it runs at commit counts the tombstones the store
holds then, which a `Drop` has removed. TypeScript serves no owned
collection, so it has no `Drop`; its client sees a dropped collection as
any reset.

**Indeterminate commits.** A store that cannot tell whether a failed
commit took effect returns `ErrIndeterminate` (TypeScript `Indeterminate`).
The State then stops: it publishes no staged live writes, answers
`indeterminate` to the command in flight, ends every stream, and fails every
later call with `ErrStopped` until the application closes it and opens it
again, which reloads indexes, counts and outcome metadata from what the
store actually holds. A State never serves on a guess about its store.

Shipped stores:

- `NewMemStore(MemLimits{Rows, Bytes, Collections})` (Go): bounded; a
  write past a limit fails `ErrFull`.
- `sqlitestore.Open(ctx, db *sql.DB, sqlitestore.Options{Prefix,
  Limits: sqlitestore.Limits{Rows, Bytes, Collections}})` (Go, module
  `go/state/sqlitestore`, its own `go.mod`, so the core module gains no
  dependency): rows, collections, outcomes and metadata in tables whose
  names start with `Prefix` (`keywire_state_` if empty; else 1 to 32
  lowercase ASCII letters, digits and underscores, starting with a
  letter) of a SQLite database the application opens and may share with
  its own tables, and with other stores under other prefixes. The store borrows
  `db`: `Close` releases what the store holds and never closes `db`.
  - Driver: the tested driver is the pure-Go `modernc.org/sqlite`; it is
    what the module's tests and `storetest` runs use. Another driver may
    be used if it passes `storetest.Run` and `storetest.RunNative`.
  - Transactions: `database/sql` has no portable way to begin an
    immediate transaction, and SQLite transactions do not nest, so the
    store does not use `*sql.Tx`. Each Update takes a dedicated
    connection from the pool (`db.Conn`), checks on it that
    `PRAGMA journal_mode` is `wal` and `PRAGMA synchronous` is `2` (FULL)
    (else the Update fails before writing, as a misconfigured pool), and
    runs `BEGIN IMMEDIATE`, the update, and `COMMIT` or `ROLLBACK` as
    plain statements on that connection. The store's own statements are prepared
    on that connection once per Update, however often it runs them, and
    closed before the transaction ends, on every outcome. Reads (`ReadRows`,
    `Store.Outcome`) take their own connection and run in one read
    transaction (a WAL snapshot), never on the Update's connection. Open
    checks the schema version it wrote, 1 (another fails Open) and reads
    the rows, bytes and collections
    held from counts kept beside them, without loading anything: a store
    holding more than its Limits fails Open with `ErrFull`. Open's own
    setup runs in one `BEGIN IMMEDIATE` on one connection, disposed of as
    an Update's is when its `COMMIT` or `ROLLBACK` fails.
  - Usage: `Tx.Usage() (Usage, error)` returns `Usage{Used, Limits
    sqlitestore.Limits}` with `Left()`. `Used` counts every row,
    tombstones included, every byte of ids and data, and every
    collection held, as of the Update so far, its own writes included.
    These are the counts the store enforces its Limits by, kept beside
    the rows, so the result is exact, not an estimate: a write that
    would take a field past its limit fails `ErrFull`, and so `Left()`
    is what more writes may take. This holds in a State's Update and in
    a command handler, since both reach the handle through `Tx.Native`,
    and in the store's own `Update`. A rollback discards the counts with
    the writes. After the function given the `state.Tx` returns, the
    State may purge tombstones in the same transaction, which only lowers
    the counts. After `SealNative`, `Usage` fails `ErrTxDone`.
    `Store.Usage(ctx)` reads the counts as of the last commit, from a
    read snapshot, without waiting for an Update in progress.
  - Native handle: `StoreTx.Native()` is a `*sqlitestore.Tx` wrapping
    the Update's connection with only `ExecContext`, `QueryContext` and
    `QueryRowContext`, each taking exactly one statement. The last two
    return a `*sqlitestore.Rows` (`Next`, `Scan`, `Columns`, `Err`,
    `Close`) and a `*sqlitestore.Row` (`Scan`, `Err`), so the store
    tracks the results open: at most `MaxOpenResults` (16) at once, a
    query past it failing `ErrTooManyResults` before it runs; a result
    stops counting once closed, read to its end, or scanned (a Row). `database/sql`
    does not expose SQLite's prepare tail, and some drivers run every
    statement of a multi-statement string, so the handle checks the SQL
    itself, before sending it, with a small SQL-aware tokenizer: it skips
    `--` and `/* */` comments, `'…'` strings, `"…"`, `` `…` `` and
    `[…]` identifiers and `x'…'` blobs, so a `;` in any of those does
    not end the statement, and every other `;` does. Only the first word
    is read as a keyword, and the next one or two of a `CREATE`: a
    `CREATE [TEMP|TEMPORARY] TRIGGER` is refused (`ErrStatementRefused`),
    since its body holds statements of its own; an application creates
    its triggers on the database itself, outside a native transaction.
    A word elsewhere (a table named `trigger`, a column named `begin`) is
    never structure. The text
    must be one statement, optionally followed by one `;` and only
    whitespace or comments; anything else fails `ErrNotOneStatement`
    without being sent (`INSERT …; COMMIT;` is refused whole). The
    statement's first keyword must be one of `SELECT`, `VALUES`, `WITH`,
    `INSERT`, `REPLACE`, `UPDATE`, `DELETE`, `CREATE`, `DROP` or `ALTER`;
    every other one (transaction control, `PRAGMA`, `ATTACH`, `DETACH`,
    `VACUUM`, `ANALYZE`, `REINDEX`) fails `ErrStatementRefused`. Text the
    tokenizer cannot close (an unterminated string, comment or quoted
    identifier) is refused, never passed through. After `SealNative` every call
    fails `ErrTxDone`; a `Rows` it returned must be closed by then, and
    the store closes any left open before committing.
  - Pool: an Update holds one connection for its whole length, and reads
    take another, so `db` must allow at least two open connections; Open
    fails when `db.Stats().MaxOpenConnections` is 1. With exactly two,
    reads by the State and the application's own queries share one
    connection and wait for each other, never for the Update; an
    application with its own concurrent queries raises the limit. A
    `:memory:` database is one per connection and cannot be used, and an
    in-memory database cannot be in WAL mode: a database file is
    required, and Open checks it (`PRAGMA database_list`).
  - Failures: a failure before COMMIT runs `ROLLBACK` and keeps nothing,
    and the connection returns to the pool. A failed `COMMIT` (or a
    failed `ROLLBACK`) is `ErrIndeterminate`: SQLite may leave the
    transaction open, so the store discards that connection (`Conn.Raw`
    returning `driver.ErrBadConn`), so it never returns to the pool and
    no application query runs inside the abandoned transaction; the
    store then refuses Updates until reopened.
  - `ReadRows` reads, in one read transaction, first the versions and
    sizes of at most limit+1 rows (`length(data)`, no payload), chooses
    the page from them (at least one row), and only then fetches the
    page's rows: no row past the page is read. `Rows`, `Bytes` (ids and
  data of rows held) and `Collections` bound what it keeps; a write past
  one fails `ErrFull`. The application's own tables are not counted.
  It passes `storetest.Run` and `storetest.RunNative`.
  - Performance: `go/state/sqlitestore/cmd/livebench` measures live rows
    rewritten on a schedule beside small persistent writes, with local
    watchers and clients over keywire connections; its
    [README](../go/state/sqlitestore/cmd/livebench/README.md) holds the
    scenarios and the results observed over 3 × 60 s runs of each. From
    them keywire states a bound for that hardware and setting only, a
    target the benchmark checks there rather than a guarantee: at the
    reference workload, on a Mac Studio (Apple M5 Max) with `fullfsync`,
    small writes commit with p99 ≤ 75 ms, terminal commits with
    p99 ≤ 125 ms, and live rows reach local watchers and network clients
    with p99 ≤ 30 ms.
- `memoryStore()`, `indexedDBStore(name)` (TypeScript): `write` is one
  IndexedDB transaction; an aborted transaction rejects and keeps nothing.

### 4.2 Conformance (`go/state/storetest`, `storeConformance`)

`storetest.Run(t, open func(t *testing.T) state.Store)` checks a
third-party Go store; `storeConformance(open)` returns the TypeScript
cases as named async functions for any test runner.

Go cases:

| Case | Checks |
|---|---|
| VersionsFollowChanges | every Put takes the next version; reads are in version order |
| PagesAreBounded | limit and maxBytes, at least one row, More |
| PagesAreSnapshots | epoch, floor, head and rows of one commit under concurrent writes |
| FailedUpdateKeepsNothing | an erroring fn leaves rows and outcomes unchanged |
| TxGetSeesOwnWritesOnly | uncommitted writes visible in their Tx only |
| TombstoneOfAbsentRowIsKept | kept, spending a version |
| PurgeRaisesFloor | Purge drops a tombstone and raises the floor; Tombstones and OldestTombstone follow |
| StampsKeptExactly | stamp and data read back byte for byte |
| OutcomesKeptAndDropped | PutOutcome in the Tx; DropOutcomes by At, oldest first, at most max; DropAllOutcomes; Outcomes counts; OutcomeMeta kept |
| OutcomeResultsKept | a ResultStore only, else skipped: results kept byte for byte, read in the Tx and from the committed snapshot; OutcomeResultBytes counts them, a replaced result and one replaced by PutOutcome uncounted; DropOutcomeResults returns the bytes it dropped; DropAllOutcomes counts none |
| DiscardIsLocal | Discard drops every row and tombstone of one collection, writes none, raises the floor to the head; others untouched |
| DropRemovesCollection | Drop removes every row and tombstone of one collection, writes none, consumes one version; the dropped, a never-written and a re-created collection read with floor at the drop's version; others untouched; Drop of a collection not held changes nothing and consumes no version; a failed Update keeps the collection |
| DropFloorSurvivesReopen | a persistent store keeps the drop floor: an absent collection reads with it after reopening |
| EpochAndHeadSurviveReopen | a persistent store keeps both |
| ReadersConverge | readers resuming from each returned cursor, interleaved with writers, end with exactly the live rows, see every deletion not past the floor, and see versions only increase |
| OutcomeReadIsSnapshot | `Store.Outcome` during an Update that put the outcome and has not committed returns not found, without waiting; after the commit, the outcome |

`storetest.RunNative(t, open, probe)` adds the cases for a store with a
native transaction; `probe` writes and reads one application record
through it (`Write(native any, key, value string) error`, `Read(native
any, key string) (string, bool, error)`) and reads a committed one
outside any Update (`ReadCommitted(s Store, key string) (string, bool,
error)`):

| Case | Checks |
|---|---|
| NativeCommitsWithRows | a record and a row written in one Update are both there after it, and after reopening |
| NativeRollsBackWithFn | an erroring fn keeps neither the record nor the row |
| NativeSeesOwnWrites | a record written is read back in the same Update, not in a concurrent read |
| NativeEndsWithUpdate | after `SealNative`, and after the Update returns, the handle fails `ErrTxDone`; a handler's goroutine that kept it cannot write between the handler's return and the commit |
| NativeNotInReadRows | records never appear in pages, versions or counts |

`storetest.RunFeeds(t, open)` checks a `FeedStore`:

| Case | Checks |
|---|---|
| FeedAppendsInOrder | each append takes the next number; times never decrease; entries read back exactly, an empty one empty, not absent; a feed not held reads empty at Start 1 with a zero nonce |
| FeedPagesAreBounded | limit and maxBytes, at least one entry |
| FeedFailedUpdateKeepsNothing | an erroring fn keeps no append, trim or new feed; the next append takes the lost number |
| FeedTrimRaisesStart | by number and by time, a prefix; within the transaction and after; trimmed whole, Start = Head+1 and appends go on; appended and trimmed in one transaction, never kept |
| FeedDropStartsOver | DropFeed removes the feed; written again it starts at 1 under a new nonce; Feeds lists those held, after a name, at most limit |
| FeedReadIsSnapshot | ReadFeed during an Update that appended sees none of it, without waiting |
| FeedSurvivesReopen | a persistent store keeps meta, nonce and entries |

TypeScript cases: `loadsWhatWasWritten`, `writeIsAllOrNothing`,
`purgeRemoves`, `discardRemovesAll`, `stampsKeptExactly`, `loadRefusesPastLimits`,
`survivesReopen`.

## 5. Wire

### 5.1 Streams and framing

<!-- Source: go/internal/statewire/head.go (ReadHead, Rest), go/state/serve.go (serve), go/state/admit.go (admitted), go/state/access.go (requestOpts, WithMaxPayload, WithAdmit, WithReadTimeout, WithDeadline), go/state/query.go (serveQuery), go/state/channel.go (serveChannel), go/state/commands.go (runRegistered, execute) -->

Every stream of the service carries one **exchange**. Each message is a
4-byte big-endian length and an `Envelope`, at most the receiver's **frame
bound** (5.4); a length over it resets the stream with code 0 before any of
the message is read.

Decoding is strict; any deviation resets the stream with code 0:

- Before allocating, the decoder walks the message's fields once and
  counts every repeated field at every depth against its bound (5.2).
- A field number appears at most once unless repeated; an Envelope holds
  `version` and exactly one body it knows.
- The Envelope is closed: a field number it does not declare is refused.
  Every message within a body, at every depth, is open, as spec/README.md
  states for protobuf messages: a field it does not declare is checked for
  being well formed (wire type 0, 1, 2 or 5, a shortest varint, a length
  within its message, in ascending order with the others) and skipped,
  without being decoded, kept or allocated for. Its bytes count against
  the frame bound like any other. The rules of a single occurrence and of
  no default value apply to declared fields only: an undeclared number may
  repeat, its occurrences one after another, and carry a zero or empty
  value; an undeclared length-delimited value is opaque, never parsed.
  Declared fields keep every rule, nested ones included: a oneof's
  members still exclude each other and repeated fields are still counted
  against their bounds. A oneof none of whose members the receiver knows
  is absent, which the exchange then refuses wherever it requires one
  (5.6).
- Strings are valid UTF-8 and pass the name rules where they are names;
  fixed-size bytes have their exact size (epoch 16, command id 16, writer
  32, bucket digest 32, blob digest 32; a hash page 1 to 1024 hashes of
  32 bytes); integers are within their stated range (a
  varint past 64 bits, or a value past its field's range, is refused; a
  chunk size is a power of two from 2^16 to 2^24).
- Each exchange is a state machine (the table in 5.3): a message not
  allowed in the current state, or from the wrong side, is refused.

The opener's first Envelope carries `version` and either an optional
`trace` or its request; after a `trace`, the request carries no `version`. The
responder's first carries `version` too; later Envelopes carry 0. This
document specifies version **1**, the only version a State speaks.

A responder reads the version of an opener's first Envelope before the
body: fields come in order, so `version` is read first. If it speaks no
requested version, older or newer, it answers `Failure{code: "version",
supported}` without reading the body, and closes. The length must still
be within its frame bound. The opener reports that Failure
with its `supported` list (Go `*Failure`, TS `Failure`), so a peer of
another version is told apart from a broken one. The responder waits at most
RequestTimeout after the service byte for the request (its head for a
command, query or channel open), including any preceding `trace`, then resets
with code 0; the opener bounds its own wait by the call's context. There
is no connection-level hello.

**Trace context: order.** The opener may send one `trace` Envelope as its
first message,
with `version`; its request follows as the second message, without
`version`. Without a `trace`, the exchange is as before. Anything else
resets the stream with code 0: a `trace` from the responder, a `trace`
anywhere but first, a second one, a second message that is not a request,
or a request that carries `version` after a `trace`. A responder never
waits to learn that a `trace` is not followed: the stream ending, a reset,
the deadline below or an invalid next message ends it.

**Reading.** The responder checks the first message's length against its
frame bound and reads the Envelope's `version` before anything else, as
now: another version is answered `Failure{version}`
without reading the rest. Then, if the next tag is field 36:

- the Envelope's length must be at most **578** bytes (version 2, tag 2,
  length 2, `parent` 57, `state` 515), else it resets with code 0 before
  allocating or reading the rest;
- nested lengths are checked before any copy, and decoding is as strict as
  for every Envelope (one occurrence of each field, ascending order,
  shortest varints, no default value written); a field of `TraceContext`
  it does not declare is skipped as in any open message, within the same
  578 bytes;
- then the request is read as a first message is (5.1), its head read in
  the same way but with `version` forbidden instead of required (a head
  reader with an explicit mode for each, decoding as strictly).

One deadline covers both: RequestTimeout from the service byte to the
request (its head for a command, query or channel open); a `trace` does
not restart it. The payload's read timeout and the route's deadline start
at admission, as now.

**Trace context checks.** Any failure resets with code 0. The responder
applies these checks whether or not it has an Observer:

- `parent` is `00-` + 32 + `-` + 16 + `-` + 2 lowercase hex digits,
  55 bytes, the trace id and the parent id not all zeros. A traceparent of
  another version is refused: a later version comes with a later State.
- `state`, present only with `parent`, is 1 to 512 bytes: at most 32
  list members separated by `,`, with optional spaces and tabs around
  each, each `key=value` as in W3C Trace Context Level 1, 3.3.1; no key
  repeats.

A malformed trace context refuses the request, as any malformed field
does: every input is checked strictly. This puts tracing in a request's
path; an opener avoids it by checking its own (below).

**Sending.** A client sends `trace` only if its Observer's `Inject`
returns a `Parent`. It checks `Parent` and `State` as above first; if
either fails, it omits the `trace` and sends the request alone, as
without one. Only as a request's first message, `sync_open` included; never on answers,
later messages or other services. Nothing is sent without an Observer.

**Receiving.** With an Observer, the responder passes it to `Extract`
with the peer before `state.serve` starts; without one, it drops it. A
guest's is accepted alike and is untrusted (spec/observe.md, section 1); accepting one
changes nothing else a guest may do (a guest still may not `sync_open`).

**Requests read up to their payload.** Every field of every message
comes in ascending order of its number, in the one form above, and an
Envelope ends with its body. In a `command`, `query` or `open_channel`
the payload (`payload`, `args`) is the last field this version defines
before the trailer (`Command`: id 1, name 2, payload 3; `Query`: name 1,
args 2; `OpenChannel`: name 1, payload 2), and every number up to it is
taken. A Node reads such a first message in
order: the length, `version` (required without a trace, forbidden after
one), the body's tag and length, which must end
where the message does, the fields before the payload (a command's id, of
exactly 16 bytes, and the name, valid UTF-8 of at most MaxName bytes),
and the payload's tag and length: its **declared length**, 0 when the
payload is absent (an empty payload is never written). Every field of
the body numbered past the payload's is the request's **trailer**,
whether a release declares it or not (5.6): a field added to these
requests takes a number past the payload's and counts against the
trailer in every release of this version. The trailer runs from the end
of the payload, or, the payload absent, from the first tag numbered past
the payload's, to the end of the message, every tag, length and value
included. A tag whose number exceeds the payload's shows the payload
absent; the Node may have read that tag, and keeps it to check with the
rest. The trailer is at most **MaxTrailer** (1024) bytes, known from the
lengths before any of its values is read or the message allocated; it
is read with the payload, within the same timeout, and checked as the
rest of the message is: a field this release does not declare is
skipped.
That head is at most 96 + MaxName bytes, and anything out of order, out of
form or past those bounds resets with code 0 before any byte more is read.
Every other request is read whole.
Then, in order:

1. the checks of the request's kind: the Node an owner, Access, then
   `Authorize` (section 6); a peer refused there never reaches what
   follows, whatever it declared;
2. the registration's cap (`WithMaxPayload`, by default MaxPayload, or
   MaxQueryArgs for a query): a larger declared length is answered
   `too_large`;
3. the registration's `Admit`, if any, with the route's name and the
   declared length: its refusal is answered with a `*Rejection`'s code
   and message, any other error `internal`, unless the request was
   refused (section 6) since its check: a refused peer is told only the
   State's `forbidden`, whatever Admit returned, a channel open's
   included;
4. only then is the payload allocated, at exactly the message's length
   (the head, the declared length and the trailer), and read, within the route's **read timeout** of the admission
   (`WithReadTimeout`, by default RequestTimeout; of the cap's check
   without `Admit`); a payload cut short, not read in time or failing to
   decode resets with code 0, and releases the admission; no handler
   starts for it.
   Admit and the read run under the request's check: a refusal (section
   6), or the peer going away, interrupts the read at once, whatever of
   the payload came, releases the admission and ends the request, a
   refused one with `forbidden`; no handler starts for it, and a refusal
   is looked for again just before the handler starts. Only from then on
   does a command run through a refusal, committing with its answer
   withheld (2.4).
   Until its payload is read, a command's stream is reset with code 1 if
   the State stops, as every other stream is; once read, its answer goes
   whatever happens to the State (2.4).
5. if the registration has a **deadline** (`WithDeadline`, 1 s to 24 h;
   none by default), it is the admission (3, or 2 without `Admit`) plus
   that duration, and bounds everything from there to the release: the
   payload's read, which ends at the earlier of the read timeout and the
   deadline (a payload the deadline cuts is answered `timeout`, not reset
   with code 0, and releases the admission); every wait after the read
   and before the handler starts (a command's wait for another in flight
   under its key, 2.4; a channel's wait for its check before
   `channel_opened`, section 6), after which `timeout` is answered, the
   admission released once and no handler started; the handler, whose
   context ends at the deadline (a query's at the earlier of it and
   QueryTimeout); and the sending of
   the answer, its wait for the request's check and its write. Once the
   handler runs:
   - a query not answered by the deadline is answered `timeout`, as one
     past QueryTimeout is; a query's source does not wait for its check,
     its answer does, and the deadline ends that wait alike;
   - a command handler returning an error, other than a rejection, once
     the deadline passed commits nothing and is answered `timeout`. One
     returning nil, or a rejection, commits as without a deadline: the
     deadline bounds the handler, not the commit. A command that
     committed is never answered `timeout`: its answer not sent by the
     deadline is withheld, its stream reset with code 1, and its client
     learns the outcome by a read-back or a resend, as after a lost
     answer (2.4). Like a query's source, a command's handler does not
     wait for its check; its answer does;
   - a command is answered `timeout` only when nothing under its key can
     commit: when the deadline ends it while it holds its key (2.4,
     step 2), before its handler starts or once its handler returned an
     error. A command whose payload the deadline cuts, which holds no
     key, or that the deadline ends waiting for another in flight under
     its key, which may still commit, has its stream reset with code 1
     instead: its outcome is unknown, as after a lost answer, and a
     read-back or a resend learns it;
   - a channel's handler has its context ended at the deadline and the
     channel ends with `timeout`, whatever the handler returned, unless
     the handler had closed its side: the deadline caps the channel's
     life, since its admission is released only once its handler
     returned.

   The deadline ends at the release, which comes exactly once, after the
   handler returned and its answer (a query's `query_result`, a command's
   `command_result`, a channel's last `channel_message`) was sent, or once
   the request failed, never before. No wait or write of the Node's holds
   the release past the deadline: a write of the answer that flow control
   holds, a peer not reading, ends at the deadline, the stream reset with
   code 1 (a command that committed keeps its outcome, which a resend
   gets), and the release follows at once; a channel's message likewise,
   its handler's context ended. On a compressed stream, where a write may
   return with its last bytes still queued for the encoder (compression.md,
   Sending), the answer counts as sent only once the encoder has handed it
   all to the connection (`Stream.Drain`), and a channel's messages once
   its handler returned and they are handed over, by the deadline too,
   else the stream is reset with code 1. That wait is a write in
   progress: a refusal (section 6), or the peer going away, resets the
   stream at once, code 1, and the release follows. Without a deadline
   nothing waits for the encoder: the release comes as the handler
   returns, what is queued sent or dropped with the stream, within the
   encoder's bound. Only a handler ignoring its
   context, and a command's commit, can hold the release past the
   deadline. A
   `Failure` the request ends with, `timeout` included, is sent after the
   release. A refusal (section 6) still ends the request at once,
   `forbidden`; between the two, whichever comes first decides how the
   request ends, except that a peer refused before its `timeout` is sent
   is told only `forbidden`, as with any other answer. A `timeout` answer, like every other, waits for
   the request's check, after the release.

   A failure of the request's own, not the State's refusal (a rejection
   from a query's source or a channel's handler, a query's `busy` or
   `internal`, a command's `internal`, `conflict` or `busy`), goes by the
   deadline too: one returned after it is answered `timeout`, and one
   returned before it but not sent by it, its wait for the request's
   check or its write cut, is answered `timeout` in its place, or its
   stream reset with code 1 if some of it was written. A command's
   failure becomes `timeout` so only when it is known to have committed
   nothing under its key: its handler returned an error while the command
   held its key. Any other command failure the deadline overtakes
   (`busy`, which a replay of a committed command may get before its
   recorded outcome is looked up; `conflict` with another in flight;
   `indeterminate`; a failed commit) has its stream reset with code 1
   instead, its outcome unknown. A peer refused meanwhile is still told
   only `forbidden`.

A request refused at 2 or 3 is answered without any of its payload read
or allocated; what the peer still sends is dropped, its credit returned,
as on any close. The whole message, once read, is decoded as every
message is. Every implementation writes requests in this order, as it
writes every message; a client that wrote them otherwise is refused.

Ending: an answer is followed by the responder closing its write side. A
subscription, log subscription or channel ends when the client closes or
resets the stream. A failure ends a stream with one `Failure`.

### 5.2 Messages (`proto/keywire/state/v1/state.proto`)

```proto
syntax = "proto3";
package keywire.state.v1;

message Envelope {
  uint32 version = 1;          // first message of each side: 1; later 0
  oneof body {
    // requests, after any optional trace
    InfoRequest info = 2;
    Subscribe subscribe = 3;
    SubscribeLog subscribe_log = 4;
    ReadLog read_log = 5;
    Command command = 6;
    Query query = 7;
    ReadBlob read_blob = 8;
    WriteBlob write_blob = 9;
    OpenChannel open_channel = 10;
    SyncSummary sync_open = 11;   // shared anti-entropy
    ReadOutcome read_outcome = 12;
    SubscribeFeed subscribe_feed = 13;
    ReadFeed read_feed = 14;
    // answers and later messages
    Info info_result = 20;
    RowBatch rows = 21;
    LogBatch log = 22;
    CommandResult command_result = 23;
    QueryResult query_result = 24;
    Blob blob = 25;               // both ways: a page of a chunk
    BlobReady blob_ready = 26;
    BlobWritten blob_written = 27;
    ChannelOpened channel_opened = 28;
    ChannelMessage channel_message = 29; // both ways
    SyncBatch sync_batch = 30;           // both ways
    SyncSummary sync_summary = 31;       // responder's summary
    Failure failure = 32;
    OutcomeResult outcome_result = 33;
    BlobHead blob_head = 34;
    BlobHashes blob_hashes = 35;  // both ways
    TraceContext trace = 36;      // opener only, before its request
    FeedBatch feed = 37;
  }
}

message TraceContext {
  string parent = 1;  // W3C traceparent version 00, exactly 55 bytes
  string state = 2;   // absent, or W3C tracestate of 1 to 512 bytes
}

message InfoRequest {}
message Info {
  repeated uint32 versions = 1;          // 1 to 16
  uint64 frame_bound = 2;
  bytes outcome_epoch = 3;               // 16 bytes
  uint64 outcome_age_ms = 4;  uint64 max_outcomes = 5;
  uint64 max_name = 6;  uint64 max_value = 7;  uint64 max_payload = 8;
  uint64 page_entries = 9; uint64 page_bytes = 10;
  uint64 max_query_args = 11; uint64 max_query_result = 12;
  uint64 max_channel_message = 13; uint64 max_blob = 14;
  uint64 chunk_size = 15;
}

// code 1..64 bytes [a-z0-9_]; message <= 256 bytes; supported 0 to 16
message Failure { string code = 1; string message = 2; repeated uint32 supported = 3; }

message Cursor { bytes epoch = 1; uint64 seq = 2; }
message Subscribe { string collection = 1; Cursor cursor = 2; } // cursor absent first time
message Row { string id = 1; uint64 version = 2; bytes data = 3; bool deleted = 4; }
// rows: at most PageEntries
message RowBatch { bool reset = 1; repeated Row rows = 2; Cursor cursor = 3; bool synced = 4; bool more = 5; }

message SubscribeLog { string log = 1; bytes epoch = 2; uint64 offset = 3; uint64 tail = 4; } // epoch empty or 16
message ReadLog { string log = 1; bytes epoch = 2; uint64 before = 3; uint64 limit = 4; }   // limit 1..PageEntries
// entries: at most PageEntries, each at most MaxValue
message LogBatch { bool reset = 1; bytes epoch = 2; uint64 offset = 3; repeated bytes entries = 4; bool synced = 5; }

// epoch empty (then after 0) or 16; after: the cursor's seq
message SubscribeFeed { string feed = 1; bytes epoch = 2; uint64 after = 3; }
message ReadFeed { string feed = 1; bytes epoch = 2; uint64 after = 3; uint64 limit = 4; } // limit 1..PageEntries
// seq 1..2^63-1; time_ms 1..2^53-1; data <= MaxValue
message FeedEntry { uint64 seq = 1; uint64 time_ms = 2; bytes data = 3; }
// epoch 16; entries at most PageEntries, ascending, each within
// (cursor's seq + missed, next], or (0, next] with reset
message FeedBatch { bool reset = 1; bytes epoch = 2; repeated FeedEntry entries = 3; uint64 next = 4; uint64 missed = 5; bool synced = 6; }

message Command { bytes id = 1; string name = 2; bytes payload = 3; } // payload <= MaxPayload or the route's cap
message CommandResult { oneof outcome { Accepted accepted = 1; Rejected rejected = 2; } }
message Accepted { bytes result = 1; }   // at most MaxCommandResult; added within version 1 (5.6)
message Rejected { string code = 1; string message = 2; }  // as Failure's

message ReadOutcome { bytes id = 1; }                     // 16 bytes
message OutcomePending {}
message OutcomeUnknown {}
message OutcomeResult {
  bytes outcome_epoch = 1;                                 // 16 bytes
  bytes digest = 2;                                        // 32 bytes with accepted or rejected, else empty
  oneof outcome { Accepted accepted = 3; Rejected rejected = 4; OutcomePending pending = 5; OutcomeUnknown unknown = 6; }
}

message Query { string name = 1; bytes args = 2; }      // args <= MaxQueryArgs or the route's cap
message QueryResult { bytes data = 1; }

// variant at most 64 bytes; chunk_size the opener's ChunkSize; from a
// chunk boundary (a multiple of chunk_size, or the size); digest empty
// or 32 bytes: optional at from 0, required when from > 0, checked
// whenever present
message ReadBlob { string name = 1; bytes variant = 2; uint64 from = 3; uint64 chunk_size = 4; bytes digest = 5; }
// size 0..MaxBlob; digest 32 bytes
message BlobHead { uint64 size = 1; bytes digest = 2; }
// prefix may be empty; size 0..MaxBlob; chunk_size the opener's ChunkSize; digest 32 bytes
message WriteBlob { string prefix = 1; uint64 size = 2; uint64 chunk_size = 3; bytes digest = 4; }
// held: a chunk boundary, 0..size
message BlobReady { uint64 held = 1; }
// hashes: 1 to 1024 chunk hashes of 32 bytes, concatenated
message BlobHashes { bytes hashes = 1; }
// data: 1..PageBytes bytes, within one chunk
message Blob { bytes data = 1; }
message BlobWritten { string name = 1; }

message OpenChannel { string name = 1; bytes payload = 2; } // payload <= MaxPayload or the route's cap
message ChannelOpened {}
message ChannelMessage { bytes data = 1; }               // <= MaxChannelMessage

// Shared anti-entropy
message SharedEntry {
  string id = 1; bytes value = 2; bool deleted = 3;
  uint64 time_ms = 4; uint32 counter = 5; bytes writer = 6;
}
// buckets: exactly 16
message CollectionDigests { string collection = 1; repeated bytes buckets = 2; }
// collections: at most the receiver's MaxCollections, ascending, distinct
message SyncSummary { repeated CollectionDigests collections = 1; }
// entries: 1 to 60
message SyncBatch { string collection = 1; repeated SharedEntry entries = 2; }
```

### 5.3 Exchanges

An opener may precede any request below with one `trace` as specified in
5.1. The table starts at the request, after that optional message. A
responder never sends `trace`; neither side sends it later in an exchange.

| Request | Then |
|---|---|
| `info` | `info_result`, close |
| `subscribe` | `rows`, repeatedly, until the opener ends the stream |
| `subscribe_log` | `log`, repeatedly; the first, sent even when empty, is a reset when the epoch is empty; `synced` on each that reaches the head |
| `subscribe_feed` | `feed`, repeatedly (2.10): the first, sent even when empty, a reset when the epoch is empty, not the feed's, or the cursor past the head; then each with entries or news; the Node resets the stream with code 3 when a batch stays untaken for FeedStall |
| `read_feed` | one `feed` batch, close |
| `read_log` | `log` batches, the latest first, the first ending at `before` and each next where the last starts, close; or `stale` |
| `command` | `command_result`; or a `Failure`, among them `timeout` once the route's deadline passed with nothing under the key able to commit (5.1) |
| `read_outcome` | `outcome_result`, close |
| `query` | `query_result`; or a `Failure`, among them `timeout` past QueryTimeout or the route's deadline (5.1) |
| `read_blob` | `blob_head`, `blob_hashes` pages, `blob` pages from `from`, close; or `not_found`, `too_large`, `chunk_size`, `changed`, `busy`, `internal`, `timeout` |
| `write_blob` | `blob_ready`; the opener sends `blob_hashes` pages, then `blob` pages from `held`, and closes its write side; `blob_written`; or `not_found`, `forbidden`, `too_large`, `chunk_size`, `busy`, `digest`, `corrupt`, `short`, `timeout` |
| `open_channel` | `channel_opened`, then `channel_message` both ways; or a `Failure`, in place of `channel_opened` or ending the channel, among them `timeout` once the route's deadline passed (5.1) |
| `sync_open` | below |

**Blob bytes.** With C the request's `chunk_size` and n the blob's chunk
count (2.9), the side that has the bytes sends:

- the hash list as `blob_hashes` pages, all n hashes, in order. Every
  page holds 1024 hashes but the last, which holds 1 to 1024; a blob of
  size 0 has no page. The whole list is sent on every attempt, even a
  resumed one, since the digest covers all of it;
- then the chunks from the starting one (`from / C` on a read, `held / C`
  on a write) to the last, as `blob` pages of 1 to PageBytes bytes. A
  page never crosses a chunk boundary, and the pages of a chunk add up to
  exactly its length.

The receiver allocates the hash list once, at exactly `32·n` bytes, after
it has checked `size` against its own bound, and the chunk buffer at
`min(C, size)`. Nothing that arrives later can make either larger. A
hash page past n hashes, a `blob` before the hash list is whole, a page
crossing a chunk boundary or past `size`, or any message after the last
chunk resets the stream with code 0, before anything is allocated for
it.

A read:

1. The Node checks the request's form: a valid chunk size, and a
   32-byte `digest` when `from` > 0. Otherwise it resets with code 0.
2. After Access and `Authorize`, it answers `chunk_size` to a chunk size
   other than its own, then takes a Reading slot (`busy`) and calls
   `OpenBlob`. It answers `not_found`, `too_large` or the source's
   refusal; `changed` if `digest` is set and is not the blob's; and
   resets with code 0 if `from` is not a chunk boundary of the blob (a
   multiple of C, or `size`).
3. Otherwise it sends `blob_head` with the size and digest, the hash
   pages, the chunks from `from`, and closes. `from` equal to `size`
   sends no chunk.
4. The client resets before allocating if `size` is past its MaxSize or
   MaxBlob (`too_large`), or if a digest it sent differs from the head's
   (code 0). It fails `digest` if the hash list does not match the
   digest, and `corrupt` if a chunk does not match its hash, resetting
   with code 0 in both cases. The end of the stream before the last chunk
   fails `short`.

A write:

1. `blob_ready` comes only once the sink, size, chunk size, Writing slot,
   `BeginBlob` and `Held` admit the write (else a `Failure`).
2. The opener checks that `held` is a chunk boundary at most `size`, else
   it resets with code 0.
3. It sends the hash pages and the chunks from `held`, and closes its
   write side.
4. The Node answers `digest` when the hash list does not match the
   declared digest, before any chunk; `corrupt` when a chunk does not
   match its hash; `short` when the write side closes before the last
   chunk; and `timeout` when BlobIdle or BlobTimeout passes. Each of
   these calls
   `Abort`.
5. After the last chunk and the close, it calls `Commit` and answers
   `blob_written` or the sink's refusal.

**Shared anti-entropy.** One stream per exchange:

1. The opener sends `sync_open`: for each shared collection it declares
   and may sync on this connection (section 6), ascending by name, its 16
   bucket digests, after purging lapsed tombstones.
2. The responder takes the **intersection**: the collections named that
   it declares and may sync with the opener; others named are ignored,
   not refused. It first sends `sync_summary` with its own digests for
   exactly the intersection, ascending (empty if the intersection is),
   then the entries of every bucket of the intersection whose digest
   differs, as `sync_batch` messages, collection by collection ascending,
   ids ascending within one, then closes its write side.
3. The opener, once it has the summary, knows the intersection: a
   collection in the summary that it did not name resets with code 0. It
   sends the entries of the buckets that differ, in the same order, then
   closes its write side. The two directions run at once.
4. The exchange completes when both sides have closed their write sides
   and every received batch merged. A batch before the summary, or a
   second summary, resets with code 0.

A batch names its collection and holds 1 to 60 entries of it, filled while
its encoded body stays within 65536 bytes; an entry that does not fit
travels alone. A side's batches of one collection are contiguous, each
entry one per id, at most that collection's MaxEntries entries and
MaxBytes bytes of ids and values in all. A batch for a collection not in
the intersection, out of order, or breaking these rules resets with code
0. Each side merges the entries it receives batch by batch, each batch in
one store transaction, by section 2.6; what merged stays if the exchange
fails later, and the exchange then counts as not completed.

Hashes, integers big-endian:

- An entry's **hash** is SHA-256 of `"keywire state entry" 0x00 |
  len(collection) u16 | collection | len(id) u16 | id | deleted u8 |
  time_ms u64 | counter u32 | writer(32) | len(value) u32 | value`.
- An id's **bucket**, 0 to 15, is the high four bits of the first byte of
  SHA-256 of `"keywire state id" 0x00 | len(collection) u16 | collection |
  id`.
- A bucket's **digest** is SHA-256 of its entries' hashes concatenated in
  ascending order of their ids' bytes; an empty bucket's is SHA-256 of
  nothing.

When: by the dialer as a connection is established; on every connection
Debounce after a shared collection changed (by a write or a sync); between
two owners every Interval. At most SyncsPerConn exchanges at once per
connection; another is reset with code 1. A State not yet ready resets
every shared stream with code 2 and, once ready, opens an exchange on
every connection still current, whichever end dialed (2.6). An exchange
lasts at most SyncTimeout. A side opens exchanges only on its primary
connection to a peer, the one its new streams to the peer take (paths.md,
Measured paths), so that sync runs once per peer: none on an extra path,
such as an alternate being measured. It answers those the peer opens on
any. When the primary connection to a peer ends, the side opens an
exchange on the one that takes the peer's new streams next, if any: a
change on its way over the one that ended is not lost.

### 5.4 Frame bound

Fixed at Open from the limits and declared collections, in checked 64-bit
arithmetic; an overflow, or a bound past 2^31-1, fails Open. With `v(n)`
the bytes of `n` as a protobuf varint:

```
f(n)    = 2 + v(n) + n            a length-delimited field of n bytes
u       = 12                      any scalar field
env(n)  = u + f(n)                an Envelope: version and a body of n bytes
name    = f(MaxName)

ro      = 2u + 3 * (2 + v(MaxName + MaxValue + 64))        per-row overhead
rows    = env(4u + f(f(16) + u) + PageEntries * ro + max(PageBytes, MaxName + MaxValue))
logs    = env(2u + f(16) + PageEntries * (2 + v(MaxValue)) + max(PageBytes, MaxValue))
fe      = 2u + 2 * (2 + v(MaxValue + 2u + 12))                    per feed entry
feeds   = env(4u + f(16) + PageEntries * fe + max(PageBytes, MaxValue))
request = env(64 + name + f(max(MaxPayload, MaxQueryArgs)) + MaxTrailer)
answer  = env(u + f(max(MaxQueryResult, MaxChannelMessage, PageBytes)))
entry_c = f(MaxID_c) + f(MaxValue_c) + 3u + f(32)           per shared collection c
sync    = max over shared c of env(max(65536, name + f(entry_c)))
summary = env(MaxCollections * f(name + 16 * f(32)))
bound   = max(65536, rows, logs, feeds, request, answer, sync, summary)
```

`request` covers every request (a command, query or channel open with
its payload or args and a trailer (5.1), and the smaller rest, a blob request's digest, offset
and chunk size included); `answer` covers results, blob pages and channel
messages. A command's result enters no term: MaxCommandResult is at most
the bound of the other limits with no shared collection less 128 (7),
and a `command_result` or `outcome_result` carrying one adds under 100
bytes to it, so the bound is the same with results as without. Info,
Failure, ReadOutcome, an OutcomeResult without a result, `blob_head`,
`blob_ready`, `blob_hashes` (at most 1024 × 32 = 32768 bytes of hashes)
and the other fixed-size messages are under 65536 by their fixed bounds.
A chunk never travels in one frame, so ChunkSize does not enter the frame
bound. `feeds` never exceeds `rows` (per entry, `fe < ro` as MaxName is at
least 1; its head and data are within a row batch's), so feeds change no
bound. Under the defaults `rows`
dominates: 564579 bytes; within the bounds of section 7 the bound stays
under 2^31-1 (at every limit's most, 67691538), and the check stays as a
guard. The values are pinned by
`testdata/vectors/state/frames.json`, at the defaults, at every limit's
maximum, and at each varint length transition. A client refuses a Node
whose `Info.frame_bound` is below 65536 or exceeds its own. A Remote
uses the accepted bound for subsequent streams on that link. For example,
setting `MaxQueryArgs` and `maxQueryArgs` to 512 KiB leaves the default
frame bound unchanged. Larger requests require matching limits on both
ends or the blob transfer protocol for chunked data.

### 5.5 Compression

State streams are extension streams, so on a connection whose devices
both state the stream encodings feature they may be compressed
(compression.md). What is compressed is what the **sending** device
declares, never what the other side asks:

- The opener of a `subscribe`, `subscribe_log`, `read_log`, `read_blob`,
  `query` or `open_channel` stream asks for compression (encoding 1) and
  writes everything it sends with compression off: requests, channel
  messages it sends and closes go as plain blocks. Every other request
  (`info`, `command`, `read_outcome`, `write_blob`) opens without
  compression.
- A responder turns its write compression off as the stream starts. It
  turns it on, after the request passed its checks, only for answers it
  declared: the `rows` of an owned collection declared `Compress`; the
  `log` batches of a log registration, the blob pages of a blob
  registration, the result of a query, and the channel messages of a
  channel, each registered compressed.
- A sync exchange's opener asks for compression when it declares any
  shared collection `Compress`. Each side, opener and responder, writes
  `sync_open` and `sync_summary` plain and turns compression on around
  each `sync_batch` of a collection it declares `Compress`, off again
  after it: the other collections' entries stay out of the compression
  context.
- A peer may answer a stream asked to be compressed with plain blocks
  only, as it declares nothing, or as it bounds its encoders; a reader
  takes either. Nothing here changes the messages: an exchange reads the
  same compressed or not.

**The declaration is the application's responsibility**, and it must
leave out every collection, log, blob, query and channel that holds
secrets (credentials, tokens, keys, private notes) beside data a peer can
influence. Compression makes the length of what is sent depend on how
well it compresses with what the context already holds; whoever can put
chosen rows into that context and see record lengths on the path (an
observer of the connection; a member writing to a shared collection; a
peer whose input a log records) learns, guess by guess, whether a secret
in the same context contains what it guessed (CRIME, BREACH). Contexts
are per stream and direction, and a sync batch of an undeclared
collection is never in one, so the declaration keeps a secret collection
out of reach as long as it is not declared. Data that is public to every
reader of it, or not influenced by anyone who could watch the lengths, is
safe to declare.

*Informative:* a Node bounds the memory its compressing streams hold on
one connection (`Limits.CompressionMemory`, compression.md). Measured
with a client following 20 collections declared `Compress`, each changing
in turn (the worst case, as each write needs an encoder another stream
had): 47 bytes on the wire per 109-byte row at 1 MiB and more, against
178 uncompressed; at 4 MiB (the default) no encoder changes hands.

### 5.6 Compatibility

<!-- Source: go/internal/statewire/statewire.go (NewDecoder), go/internal/strictpb/strictpb.go (Closed.Open), ts/packages/keywire/src/state/wire.ts, ts/packages/keywire/src/strict-proto.ts -->

The wire changes as protobuf messages do: a field number, once used,
keeps its type and meaning for good and is never used again for anything
else, even after the field is retired; new fields take new numbers.
Within a version, two devices of different releases interoperate as long
as each ignores what it does not know (5.1).

A field may be added to a message within a body, without a new version,
only if a receiver that skips it still behaves correctly: what it carries
is advisory (a trace context, a hint, a statistic, an `Info` limit a
client may use). A field that changes what a message means, so that a
receiver skipping it would do the wrong thing (a deadline, an
authorization, a different reading of a field already there, a
`Failure` code's meaning, an `Info` limit a client must keep, how a
cursor or a log offset is read, anything a blob's integrity or resume
relies on), comes with a new version, which a peer that does not speak it refuses with
`Failure{version}` (5.1). So does:

- a new member of a oneof the receiver needs (`CommandResult.outcome`,
  `OutcomeResult.outcome`), since a receiver that knows none of a
  message's members finds the oneof absent and refuses the message;
- a field added to a body's data whose loss on the way would change the
  result: a `SharedEntry`, whose hash and merge (5.3) cover only the
  fields this version declares, and a `Row`;
- any change to a frame bound (5.4), MaxTrailer, the trace bound or a
  count; an undeclared field never raises a bound, and its sender keeps
  within the receiver's bounds.

`Accepted.result` (2.4) was added so. A receiver that skips it still
settles the command as accepted, which is all it can be asked of it: an
older client has no API that returns a result, so nothing of its
application waits for one, and the command's effects and its once-per-key
guarantee do not depend on it. A newer client of an older Node reads it
absent, an empty result, as no handler there can set one. It changes no
bound (5.4), and a Node never sends a result past MaxCommandResult, which
fits within the bound a client of the same limits keeps; a client
receiving one past its own MaxCommandResult treats it as an answer that
breaks the protocol, its outcome unknown (Go `ErrOutcomeUnknown`, the
outbox's `Uncertain`).

A sender writes only the fields its version declares, and the fields it
adds within the version, in ascending order like every field. It never
relies on a receiver acting on an added field: an older receiver does
not.

**New bodies within version 1.** A new request or answer body may be
added to version 1 when it starts an exchange of its own and changes no
existing one, as the feed bodies (`subscribe_feed`, `read_feed`, `feed`,
2.10) were. The Envelope stays closed: a peer that predates a body finds
it undeclared and resets that stream as malformed (code 0), and only
that stream; its other exchanges go on. A client asking such a peer for
it gets the reset as an error, and nothing tells it apart from any other
malformed exchange: there is no capability flag, as every device of a
Network is expected to run a release that knows the bodies it uses.

These rules cover the State service only. Roster records stay closed
and in one encoding (roster.md), since every device derives the same
membership from the same signed bytes.

## 6. Authorization

<!-- Source: go/state/authorize.go (guard, guardRequest, Reauthorize, raise), go/state/serve.go (conv.send, serve, serveReadOutcome, serveCommand), go/state/admit.go (admitted), go/state/query.go (serveQuery), go/state/logs.go (serveReadLog), go/state/blobs.go (serveReadBlob, serveWriteBlob), go/state/commands.go (runCommand, readOutcome), go/state/channel.go, go/state/sync.go -->

Every stream is first checked by the core: only admitted devices, and
guests admitted with a share when the State serves guests, reach it. Roles
are read at every check below as the roster admits them now
(`Conn.Admitted`), for both ends.

| Peer | Owned requests | Shared sync |
|---|---|---|
| owner (another Node) | registrations with `Nodes` | `Owners` and `Admitted` collections; entries taken as sent |
| member | registrations with `Members` | `Admitted` collections only; only entries whose `writer` is that member and that `Allow` permits |
| guest with a share | collections and registrations whose `Access` holds `Guests` | never |
| anything else | refused by the core | refused by the core |

Shared checks, each with both ends' current roles:

- before sending a summary, an entry or a batch, and before merging a
  batch: an `Owners` collection syncs only when both ends are owners; an
  `Admitted` one when both are admitted. A collection that fails the check
  is left out of the summary; a received batch for it resets with code 0.
- `Allow` vets a member's own writes, given directly. Entries an owner
  relays are taken as the owner took them, so `Allow` is a check at each
  owner's door, not a per-writer rule every replica enforces.
- A device's own role comes from the `RoleFeed` its extension was
  attached with, not from a connection (2.6): demoted, it closes every
  `Owners` collection at once and then discards it with `StoreTx.Discard`
  (local only, nothing replicates), connected or not; removed from the
  roster, it does the same for `Admitted` ones. A failed discard stops
  the State: access fails closed. The core ends connections of devices it no
  longer admits; an exchange in flight with a peer demoted meanwhile fails
  at its next check.

**Default deny.** Nothing is reachable unless declared so: every owned
collection and every registration states its `Access` (no default; 3.1),
an unregistered name is refused, and `Authorize`, when set, narrows
further per peer. Access admits by role; `Authorize` decides for this
peer, this kind of request and this name, for every role, guests
included. It runs after Access and before any handler, source or store
read; it never widens what Access refused. `Info` and shared sync are not
asked: Info carries only protocol limits and the outcome epoch, and shared
sync is governed by `Participants` and `Allow` (above).

**Slots and time.** `Authorize` runs on a stream's goroutine, never the
connection's read loop, and never while the State holds its update lock
or any stream's lock, so it may read the State or the store. At most
Authorizing calls run at once across the State. A slot is held until the
callback returns, not until its deadline: Go cannot stop a callback, so
one that ignores its context keeps its slot, and the bound on running
callbacks holds whatever they do. Each check, initial or re-check, has
one deadline, AuthorizeTimeout from when it is asked, covering both the
wait for a slot and the call; the callback's context is cancelled at
that deadline. A check whose deadline passes is refused with `forbidden`
at once (the stream is answered or ended promptly), even while its
callback still runs and holds its slot; the callback's eventual result
is discarded. Checks waiting for a slot are bounded by AuthorizeQueue;
a check that finds the queue full is refused at once. An error, a
timeout or a cancelled context refuses with `forbidden`; the reason goes
only to `OnRefused`.

**Revisions.** The State keeps two counters: the roster revision (the
role feed's `Roster` count, mux.md) and its own authorization revision,
raised by every `Reauthorize`. Each open subscription, log subscription
and channel, and each request whose answer is still to go (a log read, a
query, a command, an outcome read-back, a blob read or write), records
the pair `(roster, auth)` its last passed check was asked at; a stream or
request whose recorded pair is not the current one is unchecked. A
request's first check is the one it is asked as it is taken; the rules
below hold for requests as for streams. A trigger (the feed's `Roster` rising, this device's own role
changing, or `Reauthorize`) raises its counter, which makes every open stream unchecked at once,
and starts a check for each. A check captures the current pair when it
is asked; when it passes, it marks the stream checked at the captured
pair only if that pair is still current. If a trigger came during the
check, the pass is discarded and a new check is asked at the new pair; a
refusal ends the stream with `Failure{forbidden}` whatever the pair. So
a check that began before a revocation can never let the stream through
after it. A stream opened during a round is asked its initial check at
the pair current when it is asked, under the same rule; a stream's
initial check is its first one, and the stream sends nothing before it
passes. Triggers coalesce: a stream has at most one check asked at a
time; a newer trigger during it only makes its result stale.

**Unchecked streams send nothing.** The State keeps one revision lock
(a reader-writer lock). Each stream makes at most one frame at a time
(a page, a log batch, a channel message) and holds it until it is taken;
nothing else is queued.

- A trigger takes the lock for writing and raises its counter.
- A stream that has a frame takes the lock for reading across two steps:
  test that it is checked at the current pair, and at the pair the
  frame was made under; then take the frame for the transport. It
  releases the lock before writing the frame, so a write blocked by flow
  control holds no lock, and a raise waits only for tests in progress.
- A received channel message is handed to its handler the same way:
  test and take under the read lock, then return it to the handler
  outside it; one received while unchecked is held until a check passes.
- A request sends each message of its answer the same way: a query's,
  command's or read-back's result, each page of a log read, a blob read's
  head, each hash page and each chunk, a blob write's `BlobReady` and
  `BlobWritten`, and every Failure but the State's own refusal: an
  application's rejection is guarded whatever its code, `forbidden`
  included, and after a refusal the peer is told only the State's
  `forbidden`, with its fixed message. Before each it waits until it is checked at the
  current pair; a refusal ends it with `Failure{forbidden}` in place of
  what it would have sent, and it sends nothing more. A blob write is
  checked once more before its sink commits: refused, it commits nothing.
  A query's handler, and a log or blob read's source reads, run under a
  context a refusal cancels; a command's handler does not, so a command
  refused while it runs commits as it would have, and only its answer is
  withheld.

A refused stream ends with `Failure{forbidden}`, except one whose frame
is being written when the refusal comes: a write flow control holds up
for as long as the peer does not read cannot be followed by a Failure,
so that stream is reset with code 1 at once, which ends the write. The
Failure itself, like every Failure a Node answers with, must be written
within RequestTimeout: a peer that left too little credit for it and
does not read is reset with code 1 when that passes.

So a frame is taken for the transport only under a check at the current
pair, and once a raise has its counter up none is taken until a check at
the new pair passes. A frame taken before the raise is already handed to
the transport and cannot be recalled: a peer may receive what was sent
just before its revocation, and no more after it.

**Nothing is lost when a frame is not taken.** A stream advances only
with a frame taken:

- a subscription's cursor, and a log subscription's position, advance
  when a frame is taken, not when it is made. A page or log batch made
  under one pair and not taken (a raise came between) is dropped, and
  once a check passes the stream reads again from its cursor and makes
  it anew (the same rows, or newer ones that replaced them); after a
  refusal the stream ends `forbidden`.
- a channel's `Send` waits while the channel is unchecked; it sends once
  a check passes (within AuthorizeTimeout, which bounds every check), or
  fails `ErrForbidden` if the check refuses, after which the channel
  ends `forbidden`. A message is never half sent, so none needs resending.
  TypeScript serves no channel, so its clients see only the Node's
  answers.

Every check, first or again, asks in order: that this device is still an
owner (its feed, and for a device the connection's own admission), for
guest streams too; that the peer's role now is one the registration's
Access admits; then `Authorize`. Without `Authorize`, a re-check is the
first two, under the same revisions. The `Peer` that Access, `Authorize`
and handlers see carries the role the roster admits it with when the
request is taken, not the one it had at the handshake.

**Reauthorize.** `Reauthorize(ctx)` raises the authorization revision
(this invalidation is immediate and is never undone), then returns once
every stream and request open at its call has either passed a check at
a pair at least as new as that revision, been refused, or ended. If
`ctx` ends first it returns `ctx.Err()`; the streams and requests stay
unchecked and their checks go on. A request whose message is being
written, flow control holding it up, does not hold `Reauthorize`: its
check runs beside the write, which holds no lock, and the message counts
as delivered before the revocation; what of it is still buffered when
the core resets the stream (a roster revocation, mux.md) is dropped.
`Info` and shared sync are not guarded: Info carries no per-peer data
and asks no `Authorize`, and shared sync is checked by the roster rules
above at each summary, entry and batch. Each attempt of a resumed blob
read or write is a request of its own, checked afresh (2.9).

Owned hooks:

- `Access` on each command, query, channel, collection, feed and log/blob
  prefix, checked on every request; then `Authorize`.
- `CommandHandler`, `QuerySource`, `ChannelHandler`: see the peer and
  reject with a `*Rejection` by the application's rules. A replayed
  command's recorded answer is returned without asking the handler again
  (after the `Access` check).
- Sources (`RowView`, `LogSource`, `BlobSource`, `BlobSink`; a
  `BlobUpload` is its sink's, for the peer that began it) are handed
  the peer asking on every page and request, whatever its role (a
  guest's identity and grant included), as the roster admits it now: an
  open subscription's pages are read for the peer as its last passed
  check found it, so a role changed on the same connection reaches the
  source with the re-check (a channel handler is given the peer once, at
  open; the re-checks enforce its role after), so each may show a peer its own
  view, and refuse it with a `*Rejection`; there is one registration per
  name and no separate guest path: Guests is an `Access` bit like the
  others. A collection with a `View` serves every peer's subscription
  through it rather than the store (local reads take the store's rows);
  every commit wakes those subscriptions through one coalesced signal,
  and `ViewsChanged` wakes every subscription, of rows and logs, for
  changes outside the store and the logs, such as a grant ending. Pages
  sources return are checked like store pages.
- `OnRefused` observes every refused request, any role, with the error
  that refused it; `OnSubscribed` observes every peer's subscription to
  rows or a log, any role, as its first page is read. Both run after the
  fact and must not block.

**Shared collections never reach guests**, as a rule, not an option: a
shared replica's trust rests on roster roles, which a guest does not have;
anti-entropy sends whole buckets, which cannot be filtered per grant; and
a replica on a guest could not be withdrawn when its share ends. A Node
that wants guests to see some shared data serves it through an owned
collection with a `View` (which may read any local collection) or a query.

## 7. Limits

Every limit is a parameter with a default; values outside the bound fail
Open (Go) or throw `RangeError` (TypeScript). Fixed protocol bounds (not
settings): failure and rejection codes 64 bytes, messages 256 bytes,
version lists 16, sync batches 60 entries and 65536 bytes, 16 buckets,
blob variants 64 bytes, blob chunks MaxBlobChunks (65536) per blob, hash
pages 1024 hashes, a request's trailer MaxTrailer (1024) bytes (5.1).

| Limit | Default | Bound |
|---|---|---|
| Service | 16 | 16 to 255 |
| MaxName | 256 bytes | 1 to 65535 |
| MaxValue (row, log entry) | 512 KiB | 1 to 16 MiB |
| MaxPayload (command, channel open) | 512 KiB | 1 to 16 MiB |
| WithMaxPayload (one command, query or channel registration's payload) | MaxPayload; MaxQueryArgs for a query | 1 to that default |
| PageEntries | 1024 | 1 to 65536 |
| PageBytes | 256 KiB | 1 KiB to 16 MiB |
| MaxQueryArgs | 64 KiB | 1 to 16 MiB |
| MaxQueryResult | 512 KiB | 1 to 16 MiB |
| MaxChannelMessage | 512 KiB | 1 to 16 MiB |
| ChunkSize (blob chunk; alike on every device, 2.9) | 1 MiB | a power of two, 64 KiB to 16 MiB |
| MaxBlob (ceiling of every sink's) | 4 GiB | 1 to MaxBlobChunks × ChunkSize (64 GiB at the default ChunkSize, 2^40 at the largest) |
| Querying (Node, all connections) | 8 | 1 to 1024 |
| QueryTimeout | 10 s | 1 ms to 10 min |
| Reading (blob reads, Node, all connections) | 16 | 1 to 1024 |
| Writing (blob writes, Node, all connections) | 4 | 1 to 1024 |
| BlobIdle (between chunks of a blob read or write) | 30 s | 1 s to 10 min, at most BlobTimeout |
| BlobTimeout (one blob read or write attempt, whole) | 1 h | 1 min to 24 h |
| Commanding (commands in flight, Node) | 64 | 1 to 4096 |
| UnlockedCommanding (unlocked commands in flight, Node, beside Commanding; 2.4) | 16 | 1 to 4096 |
| RequestTimeout (first message) | 10 s | 1 s to 5 min |
| WithReadTimeout (one command, query or channel registration's payload read, from its admission) | RequestTimeout | 1 s to RequestTimeout |
| WithDeadline (one command, query or channel registration's request, from its admission to its release) | none | 1 s to 24 h |
| Authorizing (Authorize calls at once, Node) | 8 | 1 to 1024 |
| AuthorizeTimeout (slot wait and call, per check) | 5 s | 1 ms to 1 min |
| AuthorizeQueue (checks waiting for a slot, Node) | 256 | 1 to 65536 |
| ChannelsPerConn | 16 | 1 to 4096 (the core's ExtensionStreams bounds streams anyway) |
| Streams per connection | keywire Limits.ExtensionStreams (64), all extensions | core's |
| MaxCollections (shared, declared) | 64 | 1 to 1024 |
| TxRows / TxBytes (one transaction's writes) | 4096 / 64 MiB | 1 to 2^20 / 1 KiB to 1 GiB |
| LiveRows / LiveBytes (live store) | 100000 / 256 MiB | 1 to 2^32-1 / 1 KiB to 2^40 |
| MaxOutcomes | 100000 | 1 to 2^32-1 |
| OutcomeAge | 7 days | 1 h to 365 days |
| MaxCommandResult (one command's result, 2.4; a Client's too) | 512 KiB, or the most if less | 1 to the most: 16 MiB, and the frame bound of the other limits with no shared collection (5.4) less 128 |
| MaxOutcomeBytes (the results the outcomes hold, Node) | 64 MiB | MaxCommandResult (at least 1 KiB) to 2^40 |
| Tombstones (owned, per collection) | 10000 | 1 to 2^32-1 |
| MemStore Rows / Bytes / Collections | 1000000 / 1 GiB / 65536 | at least 1 each |
| SQLite store Rows / Bytes / Collections | 10000000 / 16 GiB / 65536 | 1 to 2^40 / 1 KiB to 2^46 / 1 to 2^32-1 |
| MemLogs Logs / Entries / Bytes | caller's | at least 1 each |
| Feed MaxEntries (per feed) | 10000 | 1 to 2^31-1 |
| Feed MaxAge (per feed) | none | 0, or at least 1 s |
| FeedSweep (age retention's period) | 1 min | 1 s to 1 h |
| FeedStall (a feed subscriber's untaken batch) | 30 s | 1 s to 10 min |
| Feed tails (fixed) | 64 feeds × 256 entries and 256 KiB | fixed |
| Shared MaxID | 128 bytes | 1 to MaxName |
| Shared MaxValue | 16 KiB | 1 to MaxValue |
| Shared MaxEntries (tombstones included) | 1024 | 1 to 2^20 |
| Shared MaxBytes | 1 MiB | shared MaxValue to 1 GiB |
| Shared Retention | 30 days | 1 ms to 10 years, whole ms |
| Shared MaxSkew | 1 hour | 1 ms to Retention, whole ms |
| Debounce | 500 ms | 1 ms to 1 h |
| Interval (owner to owner) | 10 min | 1 s to 7 days |
| SyncTimeout (one exchange) | 10 s | 1 s to 10 min |
| SyncsPerConn | 2 | 1 to 16 |
| MaxPendingCommands / MaxPendingBytes (TS) | 256 / 16 MiB | 1 to 65536 / 1 KiB to 1 GiB |
| maxRemotes (TS, per State) | 64 | 1 to 1024 |
| maxMirrors, mirrorRows, mirrorBytes (TS) | 64, 65536, 64 MiB | 1 to 1024, 1 to 2^24, 1 KiB to 1 GiB |
| maxLogs (TS, per Remote) | 64 | 1 to 1024 |
| maxFeeds (TS, per Remote) | 64 | 1 to 1024 |
| maxQuerying / maxWaitingQueries (TS) | 4 / 256 | 1 to 1024 / 0 to 65536 |
| maxReading / maxWaitingReads (TS, per Remote) | 2 / 256 | 1 to 1024 / 0 to 65536 |
| maxWriting / maxWaitingWrites (TS, per Remote) | 2 / 256 | 1 to 1024 / 0 to 65536 |
| maxWaitingUpdates (TS) | 256 | 0 to 65536 |
| connectWaitMs (TS) | 30 s | 0 to 10 min |
| ReadBlob MaxSize / maxSize (per call) | MaxBlob | 1 to MaxBlob |

What memory holds, and what bounds it:

- per connection: the streams the core allows, each holding at most one
  frame of at most the frame bound until it is taken (section 6); a
  subscription holds no other queue;
- requests (Node): a command's, query's or channel open's first message
  holds a head of at most 96 + MaxName bytes until it is admitted (5.1);
  its payload, at most the registration's cap, is allocated only then,
  so what Admit admits bounds what such requests hold;
- blob writes (Node): Writing × (one chunk buffer of at most ChunkSize
  + one hash list of at most 32 × ceil(MaxBlob / ChunkSize) bytes), each
  allocated once, at its exact size, from a `size` already checked
  against MaxBlob and after `BeginBlob`; at the defaults 4 × (1 MiB +
  128 KiB), whatever the blob's size;
- blob reads (Node): Reading × (one page of at most PageBytes, and the
  reader's hash list, which the source holds), and at most Reading open
  `BlobReader`s; a source that hashes with `HashBlob` holds one page more;
- Go client: per blob call, one chunk buffer and one hash list, bounded by
  its own ChunkSize and MaxBlob (MaxSize on a read), allocated only once
  the head or `blob_ready` is checked;
- commands: Commanding and UnlockedCommanding in flight; outcomes MaxOutcomes, each under
  450 + MaxName bytes (the recorded name, 2.4; under 706 bytes at the
  default MaxName) beside its result; reservations likewise; the results
  together MaxOutcomeBytes, those of commands in flight included; a
  handler's result, until it returns, MaxCommandResult;
- authorization: Authorizing callbacks running at once (held until each
  returns), AuthorizeQueue checks waiting; one recorded pair and at most
  one check per open stream, which the core's stream limits bound;
- transactions: TxRows and TxBytes staged;
- live rows: LiveRows and LiveBytes; shared indexes: MaxEntries and
  MaxBytes per collection, MaxCollections collections;
- MemStore, MemLogs: their limits; a SQLite store's counts are checked
  against its Limits at Open, a shared collection before its index is
  built;
- TypeScript client: at most maxRemotes Remotes, each with its mirrors,
  log subscriptions and outbox within their limits, waiting or not;
  waiting queries, writes and updates by their limits; blob reads,
  maxReading × (two chunks + a hash list), and blob writes, maxWriting ×
  (two chunks + a hash list: the chunk being filled and a copy of at most
  one source piece), per Remote, waiting ones holding their
  arguments only; a mirror copy is checked before it is held. Everything held for later is copied (3.2),
  so the bytes counted are the bytes held.
- core role feeds: one per extension, a channel of capacity 1 (Go); at
  most 16 listeners per feed (TypeScript).

## 8. Tests

Vectors, read by Go and TypeScript alike: `testdata/vectors/state/shared.json`
(hashes, order, clock, merge, limits, batches, Unicode ids ordered by
bytes), `state/frames.json` (5.4), `state/envelope.json` (encoded
envelopes per message, envelopes whose bodies carry undeclared fields at
every depth, a request's trailer among them, decoded as without them, and
those the decoder refuses: oversize lengths,
nested counts past bounds, duplicate fields, two bodies, an Envelope
field it does not declare, a malformed undeclared field (wire types 3, 4,
6 and 7, a long varint, a length past its message, out of order), bad
UTF-8, out-of-range integers, defaults written, fields out of order;
refusals that need an exchange's state, such as wrong-size bytes, bad
versions and messages out of state, are checked against a running State
in each runtime's tests), `state/command.json` (digests) and
`state/blob.json`: for each case its size, chunk size, how its bytes are
made (byte `i` is `i mod 251`), its hash list and its digest; the cases
are size 0, 1, C-1, C, C+1 and 3C+5 at C = 64 KiB, and 2C+1 at C = 1 MiB.

The interop tests run a TypeScript client against `go/cmd/keywire-peer`,
which serves a State: a `put` command, logs, a query, a channel, and, at
ChunkSize 64 KiB, a memory-backed blob source and sink with resumable
uploads: `blob/<size>` its pattern, `corrupt/<size>` the same with its
last byte flipped under the true hashes, `cut/<size>-<any>` a source
whose first read fails past its first chunk, and under `cut/` a sink
whose first attempt of each upload fails after its first chunk; and a
query, a channel and a command named `admitted`, capped at 16 bytes and
admitted by an Admit that refuses a declared length of 13, whose counts
the query `admissions` tells, which a TypeScript client's requests go
through (at, past and refused, empty payloads included).

Compatibility (5.6), in Go, TypeScript and Rust alike, on the streaming
head reader and against a running State, beyond the envelope vectors: a
trailer of 1024 bytes taken and of 1025 refused before any of the payload
is read or allocated, its tags and lengths counted; a trailer after an
absent payload; a request refused by the cap or Admit without its trailer
read; a malformed, cut or trickled trailer refused within the read
timeout, its admission released once; a field a release declares past
the payload still counted against MaxTrailer; undeclared fields repeated
and at their defaults taken; declared fields' rules, oneofs and counts
kept at every depth; the command digest, replay, and a shared entry's
hash and merge unchanged by undeclared fields, which are never kept,
written again or relayed.

Go (`go/state`, `go/internal/stateshared`, `go/internal/statewire`):

- rows, logs, commands, channels, queries, blobs and benchmarks:
  `subscribe_test.go` (`Rows*`), `logs_test.go`, `commands_test.go`,
  `channel_test.go`, `query_test.go`, `blobs_test.go`
  (`ReadBlobStreamsVerifiedChunks` among them), `bench_test.go`;
- serving: `UnknownVersionFails`, `FirstMessageTimeout`,
  `StateLeavesCoreServicesAlone`;
- access: `SourcesServeEachPeerItsView`, `RegistrationsAreIndependent`,
  `GuestAndNodeRegistrationsRefuseOthers`, core
  `ExtensionRefusesInviteOnlyGuest`, `ViewsWokenByCommitsAndViewsChanged`,
  `GuestRefusalObserved`;
- stores: `memstore_test.go` runs `storetest`; `live_test.go`
  (`LiveRoutedByStorage`, `FailedPersistentCommitDiscardsLive`);
  `state/storetest` (`PurgeRaisesFloor`, `OutcomesKeptAndDropped`,
  `ReadersConverge`, and the cases of 4.2), with State-level
  `TombstonesCompactByCount`; `store_test.go` `MemStoreBounded`;
- shared: `shared_test.go` (`Shared*`), `stateshared` `SharedVectors` and
  `FuzzMerge`; frames: `vectors_test.go` `FrameBoundCoversTheLargestMessages`
  and `FrameVectors`, `statewire` `LengthRefusedBeforeReading`,
  `EnvelopeVectors` and `FuzzDecode`; heads: `statewire`
  `HeadReadsTheVectorsAsReadDoes`, `HeadStopsBeforeThePayload` (bytes
  read stop at the payload; an absent payload declares 0),
  `HeadAllocatesNothingForThePayload` (a 4 MiB payload declared: its
  bytes unread, under 64 KiB allocated), `HeadRefusesWhatDecodeRefuses`,
  `HeadBoundsAndCuts` and `FuzzReadHead` (what the head takes, Decode
  takes alike, and the converse but for a name past MaxName or a command
  id not of 16 bytes); admission: `admit_test.go`
  (`MaxPayloadCapsEachRoute`, n taken and n+1 `too_large` for each kind;
  `HandleOptionsAreChecked`; `PastTheCapReadsAndHoldsNoPayload`, heads
  declaring up to 500 KiB answered with no payload sent and no
  payload-sized allocation; `PastTheCapAnswersWithThePayloadSent`;
  `AdmitRefusalReadsNoPayload`, a Rejection's code and message reaching
  the peer with no payload sent; `AdmitSeesTheDeclaredLength`;
  `UnauthorizedPeerNeverReachesAdmit`, Access and Authorize; release once
  after `AdmitReleasesAfterTheHandler`, `AdmitReleasesAfterAPanic`,
  `AdmitReleasesAPayloadCutShort` (a short frame, a connection lost
  mid-payload) and `AdmitReleasesOnlyOnceTheHandlerReturned` (a channel
  abandoned, a query refused by Reauthorize, a query and a command whose
  connection is lost); `CloseResetsACommandMidPayload`, a State closing
  without waiting for a payload still to come; `AdmitConservesQuotaUnderLoad`; `admit_refusal_test.go` `AdmitRejectionAfterRefusalIsForbidden`, a channel open, query and command refused while Admit runs told only forbidden; `RefusalInterruptsThePayloadRead`, a refusal after
  the head interrupting the payload's read well before RequestTimeout,
  releasing once and starting no handler, a command committing nothing,
  whether the rest of the payload follows or not); `read_timeout_test.go`
  `ReadTimeoutBoundsASlowPayload`, a query, channel open and command whose
  payload trickles in slower than a WithReadTimeout of 1 s, RequestTimeout
  30 s, reset with code 0 at about 1 s, released once, no handler
  started; `ReadTimeoutDefaultsToRequestTimeout`, without the option a
  payload trickling in over 1.5 s delivered under a RequestTimeout of 2 s
  and one never ending reset at about 2 s; `ReadTimeoutIsChecked`, 1 s
  and RequestTimeout taken, 1 s − 1 ns and RequestTimeout + 1 ns refused
  for each kind, and refused by logs and blobs;
  `RefusalInterruptsAReadTimeout`, a refusal during a read bounded by a
  WithReadTimeout of 10 s answered forbidden at once); `deadline_test.go`
  (`DeadlineIsChecked`, 1 s and 24 h taken, 1 s − 1 ns and 24 h + 1 ns
  refused for each kind, and refused by logs and blobs;
  `DeadlineBoundsTheWaitForTheGuard`, a query, channel open and command
  whose check a held Reauthorize keeps pending after the payload's read,
  WithDeadline 1 s, RequestTimeout and AuthorizeTimeout 30 s: released
  once at about 1 s while the check is still held, the channel's handler
  never started, the query answered timeout and not its data, the
  command, which committed, reset with code 1;
  `NoDeadlineWaitsForTheGuard`, the same without the option held until
  the check passes, then served as before;
  `DeadlineBoundsTheWaitForTheKey`, a command waiting for another under
  its key reset with code 1 at about 1 s, its outcome unknown, released
  once, its handler never started, while the one in flight, returning nil
  past the deadline, commits with its answer withheld and a resend finds
  it;
  `DeadlineReachesTheHandler`, each handler's ctx.Deadline() the
  admission plus d, a query's QueryTimeout's when shorter, and without
  the option none for a command or channel and QueryTimeout's for a
  query; `DeadlineEndsAQuery`, a source blocked past 1 s answered
  timeout; `DeadlineEndsACommand`, a handler ending with its ctx
  committing nothing, answered timeout, and one returning nil 300 ms
  before the deadline committing; `DeadlineEndsAChannel`, a handler's ctx
  ended at 1 s, the channel ended timeout and released once after the
  handler returned; `DeadlineBoundsThePayloadRead`, a payload trickling
  in under a WithReadTimeout of 10 s answered timeout at about 1 s, a
  command's reset with code 1, released once, no handler started;
  `DeadlineReplacesALateRejection`, a query's and a channel's rejection
  returned past the deadline answered timeout;
  `DeadlineBoundsAHeldFailure`, a query's and a channel's rejection and a
  command handler's error returned before the deadline, held by a
  Reauthorize check until 300 ms past it, answered timeout, the command
  committing nothing, or forbidden when the check refuses;
  `DeadlineResetsAHeldFailureOfUnknownOutcome`, a replay of a committed
  command refused busy, Commanding 1 taken, and a command conflicting
  with another in flight under its key, each held by a Reauthorize check
  past the deadline, reset with code 1, a resend getting the recorded
  outcome, the command run once; `DeadlineBoundsABlockedAnswer`, a peer
  never reading a query's 2 MiB answer, a channel's 2 MiB message, or a
  command's answer behind 5 MiB of another query's unread answers filling
  the connection's window: released once at about 1 s, the stream reset
  with code 1, the command's outcome kept and a resend getting it;
  `DeadlineDrainsACompressedReply`, on a compressed connection a peer
  never reading a channel's burst of 1 MiB and 80 KiB, whose tail the
  encoder still holds once the handler returned, and a query's answer as
  large: released once at about 1 s, never before, the stream reset with
  code 1; a query's 64 KiB answer and a channel's 64 KiB burst read as
  usual; `RefusalEndsAChannelDrain`, a refusal just before or during the
  wait for a compressed channel's tail, a peer never reading, resetting
  the stream with code 1 and releasing once within 3 s, under a deadline
  of 20 s); `go/internal/compress` `QueueDrain`, a drain ending at the write
  deadline with what is queued left, and one returning once credit comes;
  options: `state_test.go`
  `OpenRefusesBadOptions`; attach: `AttachGetsRoleFeed`, `SecondAttachFails`.

TypeScript (`src/state`): `abort.test.ts` (a query and a channel open
aborted waiting for a link, before their first frame, waiting for a
query's turn and after being written: each rejects with the reason, its
copy zeroed, nothing sent or delivered after; an aborted signal copying
and opening nothing; no signal as before, but the copies zeroed once
settled; an aborted command never sent zeroed; the copy zeroed after a
query answered, with and without a signal, a channel opened before it is
handed out, a channel open refused, and the caller's Buffer view left as
it was each time; the outbox's copy zeroed once a command is accepted,
rejected and made uncertain by a changed epoch, a `PendingCommand` taken
before keeping its bytes and resuming with them), `remote.test.ts`, `query.test.ts`,
`wire.test.ts`, `shared.test.ts`, and `interop.test.ts` (Go keywire-peer
to TS, for every exchange, shared participants converging through a Go
Node, and a TS client reaching a second Node through the echo Node).

Further cases:

- frames and wire: `frames.json` at defaults, maxima and varint
  transitions; every refused envelope of `envelope.json`; first-message
  timeout; a message out of state.
- commands: `BusyRunsNothing` (full outcomes, handler not called),
  `DuplicateWaitsForInFlight`, `ConcurrentOtherDigestConflicts`,
  `RejectionGapAdmitsNoDuplicate`, `ReplayChecksAccess`,
  `CommandingCapBusy`, `OutcomesExpireByAge`,
  `UnknownNameForbiddenToGuests`, `UnknownNameNotRecorded`,
  `CallCarriesKey`, `DuplicateRunsWhenFlightRecordsNothing`,
  `ExpiryNotUndoneByRejection` (a full store, expired
  outcomes, a rejecting handler: B still has room),
  `ReservationReleasedOnEveryPath` (success, rejection, error, failed
  commit of A and of B, cancellation), `WallClockStepKeepsOutcomes`,
  `OutcomeClockResumesAtOpen`, `ShorterAgeNewOutcomeEpoch`,
  `RestoredStoreNewOutcomeEpoch`, Go `CancelAfterSendOutcomeUnknown`,
  `UnlockedCommandHoldsNoWriteLock`, `UnlockedCommandRunsOncePerKey`,
  `UnlockedCommandRejectionAndError`, `UnlockedCommandingCapBusy`; TS
  `UncertainAfterAge`, `UncertainAfterEpochChange`, `UncertainAfterAbort`,
  `AbortBeforeSendWithdraws`, `UnsentNotUncertain`, `PendingBytesBound`,
  `PendingCommandsAreFullCopies`, `ResumeKeepsIdAndAge`,
  `PayloadCopiedOnAccept`.
- live: `LiveNeverPersisted`, `LiveLimitsFailTheUpdate`,
  `CrashKeepsOutcomeLosesLive`, `NotifiedOnlyAfterLivePublish`.
- limits: `TxStagingBounded`, `PrefixCollectionsBoundedByStore`,
  `MemLogsBounded`, TS `MirrorLimitsFailTheMirror`,
  `MirrorCopyCheckedBeforeHeld`, `CopyUnavailableDuringReset`,
  `QueryArgsAndImportedRowsCopied`, `RemotesBounded`, `NodeRemoteIsShared`, `LogsPerRemoteBounded`,
  `WaitingSubscriptionsHoldOnlyRows`, `RemoteCloseEndsEverything`,
  `SmallViewDoesNotRetainBuffer`.
- subscriptions: `ResetRestartsOnEpochChange`, `ResumeResetsWhenFloorPasses`,
  `ResetRestartsWhenFloorPassesItsCursor` (row sent, deleted, tombstone
  compacted mid-reset: the client drops it), `CompactionCommitsWithWrite`.
- feeds (`feeds_test.go`, `sqlitestore/feeds_test.go`, conformance
  `RunFeeds`): `FeedAppendCommitsWithItsTransaction` (a rolled back
  Update and a rejected command keep neither entry nor row and take no
  number; an accepted command keeps both), `FeedSubscriptionIsPushed`
  (entries before and after subscribing, pushed, with times; a read from
  a cursor), `FeedResumesAcrossReconnect` (a
  new connection resumes from the cursor with no reset; a dropped feed
  resets under a new epoch), `FeedHeadInTheTransaction` (a feed not held
  is at 0 under the epoch a read names; own appends seen; a reader from a
  head read beside a row write is sent exactly what followed),
  `FeedLocalSubscription` (the Node's own: pushed in order, a rolled
  back append never sent, from a head read beside a row exactly what
  followed, `missed` below the start, `ErrClosed` after Close),
  `FeedLocalSubscriptionEndsWithItsContext` (a waiting Next ends; no
  goroutine, wake channel or tail left),
  `FeedReaderBelowTheStartIsTold` (by count
  and by age, the sweep included: `missed` and entries from the start),
  `FeedFilterWithholdsEntries` (two readers each see only their entries,
  following and reading, and are not told of the others'; refused whole
  by Authorize, by Access, and not declared), `FeedSlowSubscriberIsCutOff`
  (appends go on beside a stalled subscriber; it is cut off with
  `ErrFeedStalled` and resumes missing nothing), `FeedThroughAForwardingNode`
  (a member connected only to Node A follows Node B's feed over a
  connection A forwards; B's filter decides for the member; A serves no
  such feed), `FeedOfANodeWithoutFeeds` (a reset as malformed is an
  error, not a stall), `FeedDeclarations` (a store without feeds and
  malformed declarations fail Open),
  `FeedTailMatchesTheStore` (every page a tail serves equals the store's,
  through appends past its bounds, trims, a drop and appends again),
  SQLite `FeedsCountTowardLimits`; TS `remote.test.ts` "feeds" (following
  and resuming on a new link; missed, withheld, news-only and reset
  batches; `FeedBatchChecked`, every refusal and a batch at every limit;
  `FeedStallResumes`; a refusal or a Node without feeds final, asked
  once; `readFeed`; `FeedsPerRemoteBounded`), `wire.test.ts`, and interop
  "feeds of a Go Node" (pushed with seq and time, resumed after a dropped
  link with no reset; below the floor, `missed` and entries from the
  start; `hidden:` entries never delivered, by subscription or read, the
  cursor passing them; `readFeed` page by page and another epoch;
  `feed-drop` resets; a real stall cut off with code 3 and resumed with
  nothing lost); envelope vectors of every feed message
  and a batch past PageEntries refused. Benchmarks: SQLite
  `BenchmarkUpdatePut`, `BenchmarkUpdatePutAndAppend`,
  `BenchmarkAppend100InOneUpdate` (an append inside a durable
  transaction), `BenchmarkFeedFanOut` (one append reaching n subscribers
  over connections, SQLite and MemStore, filtered or not) and
  `BenchmarkFeedReadFanOut` (n readers each reading the store, as with no
  tail).
- logs: `LogSyncedOnlyAtTheHead` (a catch-up of several batches synced
  only at its last; an empty log and a resumption at the head told so),
  `LogTailResumedFarBehindStartsOver`, `ReadLogAnswersInPagesLatestFirst`,
  `ReadLogTrimmedMidReadEndsAtTheStart`; interop, a TS client of a Go
  Node, the same for synced and for a read over several pages.
- indeterminate commits: `IndeterminateStopsState` (no live publish,
  streams end, `ErrStopped` until reopened, reopen reloads),
  `NativeIndeterminateStopsState`, TS `IndeterminateStopsState`.
- shared: `SharedNeverReachesGuests`, `OwnersCollectionStaysOffMembers`,
  `MemberEntriesForOwnersCollectionRefused`, `DisjointDeclarationsSyncTheIntersection`,
  `EmptyIntersection`, `AsymmetricLimitsKeepOwnBounds`,
  `DemotedOwnerDropsOwnersCollections`, `DemotedOfflineDiscards` (role
  change with no connection), `MemberOpensWithoutOwnersRows`,
  `MemberWriteToOwnersForbidden`, `DiscardWritesNoTombstones`,
  `SummaryBeforeBatches`, `BatchBeforeSummaryResets`,
  `UnnamedCollectionInSummaryResets`, `RoleCheckedBeforeEachBatch`,
  `PartialExchangeKeepsMerged`, `UnicodeIdsOrderedByBytes`.
- role: `SharedClosedUntilAttach`, `SecondAttachFails`,
  `NonOwnerDiscardsBeforeLoad`, `RoleChangeBetweenSnapshotAndWait` (no
  change missed), `FeedsAreBroadcast` (two extensions each see every
  change), `TSListenersBounded`, `OwnerMemberOwnerDiscards` (coalesced
  demotion and promotion still discards, by `OwnerSince`),
  `InFlightMergeDoesNotRepublish`, `FailedDiscardStopsState`,
  `FeedClosesWithNetwork` (shutdown), core `AttachGetsRoleFeed`.
- lifecycle: core `InvalidConfigAttachesNothing` (each invalid field,
  Go and TS: no Attach call, no feed, no roster watch left),
  `SecondExtensionFailsAfterFirstAttached` (the first's feed ends, its
  State stops, `New` / the constructor fails, no goroutine, timer or
  watcher remains), `AttachIsLast` (no connection or roster change
  reaches an extension before every Attach returned),
  `NoGapBetweenFeedSnapshotAndWatch` (roster changed during
  construction); state `GoReadyWhenNewReturns`,
  `TSSharedStreamBeforeReadyRefused` (code 2),
  `TSReadySyncsCurrentConnections` (a connection made before ready,
  whose only exchange was refused, syncs once ready; one that ended does
  not), `TSReadyRejectsOnClose`, `TSReadyRejectsOnInitFailure`,
  `LoadAfterCloseDoesNotOpen`, `DemotionDuringLoadDiscardsLoad`,
  `OwnerMemberOwnerDuringLoadDiscardsLoad`,
  `PromotionLoadRevalidated`, `LateLoadDoesNotReopenClosed`,
  `FeedEndStopsState` (Go `Changed` closed with `Closed` true; TS last
  call with `closed` true, then listeners gone, `onChange` throws),
  `GenerationStartsAtOne`, `GenerationAtBoundEndsFeed`,
  `SinceInitialValues`, `GoStateReadersConcurrent`,
  `RoleChangeBetweenSnapshotAndWait`, `OwnerMadeMemberKeepsAdmitted`,
  `InFlightMergeDoesNotRepublish`, `RoleLossMidExchange`,
  `BatchBeforeSummaryRefused`, `OwnersSyncEveryInterval`. Go drives the
  role in these through a test feed in place of the Network's; the
  merge itself is fuzzed for convergence (`FuzzMerge`).
- discard: `DiscardAtHeadResetsReader` (a reader exactly caught up
  before Discard gets a reset with no rows), `DiscardAtVersionCapFails`,
  `DiscardWakesWatchers`.
- drop: storetest `DropRemovesCollection`, `DropFloorSurvivesReopen`
  (run on the file and SQLite stores); state `DropReleasesCollections`
  (collections created per object under a prefix, names never reused,
  dropped, many times at a MemStore Collections limit of 2, persistent
  and live; no collection, row or byte left in either store),
  `DropResetsOldCursors` (a cursor from before the Drop, at the head,
  resets to no rows, also on a collection never written and once the
  name is written again; one from after resumes), `DropWakesWatchers`
  (an open watcher gets a reset with no rows, then the rows written
  again), `DropRefusesShared`, `DropOfNothingTakesNoVersion`,
  `DropInTransaction` (a failed update keeps the collection; rows
  written before the Drop in its update are gone, rows after it kept),
  `DropAtVersionCapFails`; SQLite `SQLiteDropUsage` (`Tx.Usage` falls by
  the collection, its rows and bytes in the Drop's transaction; a
  rollback restores all; create and drop never fill a store of two
  collections), `SQLiteDropFloorSurvivesReopen` (a cursor from before
  the Drop resets after reopening, the name written again).
- stores: `TombstoneOfAbsentRowIsKept`, `ReceivedTombstoneOfUnseenIdSurvivesReopen`;
  TS
  `IndexedDBAbortKeepsNothing`, conformance on both TS stores.
- blobs (Go `blobs_test.go`, TS `remote.test.ts`, each against a running
  State):
  - `BlobVectors` (Go and TS): every case of `blob.json`; `HashBlob` and
    the TS hasher give its hash list and digest.
  - `EmptyBlob`: a read gets a head with size 0 and the digest of
    nothing, no hash page and no chunk; a write calls `BeginBlob` and
    `Commit` with no `WriteChunk` and an empty list.
  - `ReadResumesAfterCut`: the stream is cut mid-chunk; `BlobInfo.Next` is
    the end of the last whole chunk `w` took; a second `ReadBlob` from it
    writes exactly the rest, and the output equals the blob. Also cut at
    a chunk boundary and after the last chunk (`from` = size). TS: the
    link drops mid-stream, the stream goes on over the next link, with no
    byte missing or repeated.
  - `ReadResumeOfChangedBlobRefused`: the blob is replaced between the
    attempts; `changed`, and nothing more is written.
  - `WriteResumesAfterCut`: the stream is cut after k chunks; the next
    attempt gets Held = k·C, and the Node counts that it receives the
    whole hash list and only chunks k on; `Commit` gets the full list. TS:
    the link drops, and the call resolves over the next link without
    resending held chunks or hashing the source again.
  - `HeldOffBoundaryRefused`: a sink whose `Held` is not a chunk boundary,
    or is past `size`; `internal`, `Abort` called, no `blob_ready`.
  - `CorruptChunkRefused`, for a read and for a write. Read: a reader
    whose bytes differ from its `Hashes` makes the Node end with
    `internal`; a test link that flips one byte of a page makes the
    client fail `corrupt`, and the chunk never reaches `w` or the stream,
    while those before it did. Write: a client that sends a chunk unequal
    to its hash gets `corrupt`, with no `WriteChunk` for that chunk,
    `Abort` called, and the chunks before it kept and told as Held next
    time. A Go `io.ReaderAt` or TS source that changes between hashing
    and sending fails `changed` locally, and the changed chunk is not
    sent.
  - `DigestMismatchAtCommitRefused`: a write whose hash list is not the
    declared digest fails `digest` before any chunk, with no
    `WriteChunk`, no `Commit`, and `Abort` called. A read whose head and
    hash list disagree fails `digest`, and nothing reaches `w`.
  - `CommitOnlyAfterEveryChunk`: a short close (`short`), cancellation,
    BlobIdle or BlobTimeout (`timeout`) and a `WriteChunk` error each call `Abort`
    exactly once and never `Commit`; a `Commit` error calls neither
    again.
  - `HashListOverBoundRefusedBeforeAllocation`: a `WriteBlob` size past
    MaxBlob fails `too_large` before `BeginBlob`; a head whose size is
    past the client's MaxSize or MaxBlob fails `too_large`; a hash page
    with more hashes than n, a 1025-hash page, and a `blob` before the
    list is whole all reset with code 0. Each is checked by an allocation
    hook in the hash list's allocator: nothing is allocated for the
    list, on either side.
  - `ChunkSizeMismatchRefused`: a read and a write with another
    `chunk_size` fail `chunk_size` before any head, hash or byte; a
    `chunk_size` that is not a power of two or is out of range resets
    the stream with code 0.
  - `MemoryBoundedOnLargeBlob`: a 256 MiB generated blob, at MaxBlob 4 GiB
    and ChunkSize 1 MiB, is read and written at once through a Go Node by
    a Go client, from a generator to a hashing writer and into a sink that
    keeps nothing, with Reading and Writing at 2. The live heap's peak
    growth, sampled from `runtime.MemStats`, stays under 4 × (2 ×
    ChunkSize + 32 × MaxBlobChunks) + 48 MiB. TS: the same blob read and
    written through the test Node, the process's `arrayBuffers` growing
    less than 96 MiB (Node only). Both fail when a side holds the blob.
  - `PagesWithinChunks`: a page crossing a chunk boundary, a chunk's
    pages adding to more or less than its length, bytes past `size`, and
    a message after the last chunk each reset with code 0.
  - `ReadersAndWritersSlotted`: one read past Reading, and one write past
    Writing, is `busy`; TS maxReading, maxWaitingReads, maxWriting and
    maxWaitingWrites, past which a call fails `busy`, with waiting calls
    holding only their arguments.
  - `BlobIdleEndsStalledAttempt`: a reader that stops reading, or a
    writer that stops sending, mid-chunk or between chunks, fails
    `timeout` at BlobIdle. Its slot is freed, `Abort` called, the reader
    closed, and the next attempt resumes. A slow transfer whose chunks
    each complete within BlobIdle is not ended.
  - `BlobTimeoutCapsAttempt`: a transfer that keeps completing chunks but
    passes BlobTimeout fails `timeout`, freed and resumable likewise.
  - `ReaderClosedOnEveryPath`: success, refusal after `OpenBlob`, a cut,
    a timeout and a corrupt chunk each close the `BlobReader` once.
  - `ResumeIsANewRequest`: each attempt asks Access and `Authorize`; an
    attempt after revocation is `forbidden`, and the sink's held upload
    is not touched.
  - TS `WriteFromBlobAndStreamSource`: a `File` and a `BlobStreamSource`
    write the same blob under the same digest; `open` is called with 0,
    then with Held; nothing of the source is copied while waiting.
  - TS `ReadStreamIsPulled`: a consumer that stops reading leaves at most
    two chunks held, and the Node blocked by flow control.
  - edge cases: `ReadResumedAtZeroChecksTheDigest` (Go; TS: the
    link lost after the head, before the first chunk, the blob replaced
    meanwhile: `changed`, never the other blob), `SinkWorkBoundedByBlobIdle`
    (a sink waiting on its context, and one ignoring it and taking
    longer, each `timeout`), `ChunksDoNotOverflow` (sizes near 2^64-1),
    TS closing the Remote with a read waiting for its consumer and with a
    write hashing a gated source (`Stopped`, no upload started), TS a
    stream source yielding the whole blob in one piece (`RangeError`).
- edge cases: `PurgeSkipsReplacedTombstones` (a lapsed
  tombstone replaced by a live row or a newer deletion before the purge
  runs), `QueuedBatchRecheckedAfterDemotion` (Go and TS),
  `EndedSubscriptionsHoldNoWake`, `WatchCloseEndsNext`,
  `IndeterminateCommandOutcomeUnknown`, TS `IndeterminateIsUncertain`,
  `OldUnsentSentOnce`, `TxEndsWithItsUpdate`, TS `ResetHoldsOnlyHeldIds`
  (a mirror's reset holds only ids it held, never those of rows sent
  deleted), `ReadLogReadsLittleMoreThanItSends`, `CommandSendHonorsCtx`, TS
  `AbortEndsItsStream`, `WriteBlobBoundsCheckedBeforeAllocating` (the
  State's MaxBlob before `BeginBlob`, a sink's `too_large` refusal, and
  no chunk buffer or hash list allocated for either).
- interop: Go Node ↔ TS client for every exchange; Go and TS shared
  participants converge through a Go Node. For blobs, keywire-peer's
  source and sink with a TS client: a read of several chunks, each
  stream chunk a blob chunk, under the hashes Go computed; a write read
  back under the digest the Go sink names it by; a read and a write each
  resumed after a cut; a corrupt chunk; a `chunk_size` mismatch; the
  empty blob; twelve writes at once past the Node's Writing. A digest
  mismatch cannot come from an honest peer, so it is tested in each
  runtime against a fake one.
- version: `OtherVersionToldApart` (Go and TS). An opener of another
  version gets `Failure{version, supported: [1]}` whatever its body,
  including a `read_blob`, `write_blob` and `sync_open`, and the Go
  State's `OnRefused` sees code `version`. A client of a responder
  fixture that speaks only another version reports `version` with that
  fixture's `supported`; Go does not retry it. TS `VersionKeepsRemoteOpen`:
  a guest Remote hands the Failure to `onError`, and a `node()` Remote
  sets `error` to it; both stay "waiting", retry on the backoff, and
  connect once the fixture speaks 1, with `error` cleared and their
  mirrors resumed. Two shared participants of different versions do not
  sync, and converge once both speak the same.
- native transactions: `storetest.RunNative` on the SQLite store and on a
  test store; state `NativeCommitsWithOutcome` (a handler's record and its
  outcome both there after reopening), `NativeDiscardedOnRejection` (the
  record gone, the rejection recorded), `NativeDiscardedOnHandlerError`,
  `ReplayDoesNotRewriteNative` (a resend returns the outcome, the handler
  and its native write not run again), `NativeIndeterminateStopsState`,
  `NativeNilWithoutSupport` (MemStore), `NativeTxTyped`
  (`NativeTx[T]` with the wrong T is false), `NativeReplayAfterExpiryRuns`
  (once the outcome expired, a resend runs the handler and its native
  write again, as specified), `NativeHandleDoneBeforeCommit` (a handle
  kept by a goroutine fails `ErrTxDone` once the handler returned: the
  State's `SealNative` runs before the outcome is recorded).
- SQLite store: `storetest.Run`, `storetest.RunNative`;
  `SQLiteFailedCommitIndeterminate` and `SQLiteRefusesAfterIndeterminate`
  (failure injected at COMMIT), `SQLiteFailedCommitDiscardsConn` (a pool
  of several connections; after a failed COMMIT, application SQL on the
  pool never runs inside the abandoned transaction and sees none of its
  writes), `SQLiteNativeRefusesTxControl` (BEGIN, COMMIT, ROLLBACK,
  SAVEPOINT, RELEASE, END, ATTACH, DETACH, PRAGMA, with leading
  whitespace, comments and mixed case), `SQLiteNativeHasNoCommit`,
  `SQLiteOneStatementOnly` (`INSERT …; COMMIT;`, `SELECT 1; SELECT 2`,
  `CREATE TABLE trigger (begin); COMMIT; END`, a `;` hidden in a string,
  comment or quoted identifier is not a separator, unterminated text
  refused, nothing of a refused text runs), `SQLiteTriggersRefused`,
  `SQLiteOpenResultsBounded` (many QueryRow and Query calls, results
  closed, read to their end or abandoned; the limit; the seal closes
  what is left), `SQLiteOpenRollbackFailureDiscardsConn`,
  `SQLiteLimitsChecked`, `SQLitePageFetchesOnlyItsRows` (a row too
  large for the page is never fetched),
  `SQLiteStatementKinds` (each allowed first keyword passes; VACUUM,
  ANALYZE, REINDEX and the rest refused), `SQLitePrefix` (the suite under another prefix; two stores in one database kept apart, limits counted each), `SQLitePrefixChecked`, `SQLitePoolOfOneRefused`,
  `SQLiteMemoryDatabaseRefused`, `SQLiteReadsWithTwoConns` (an Update in
  progress does not block a read with two connections),
  `SQLiteChecksEveryUpdateConn` (a pooled connection without
  synchronous=FULL fails the Update before writing), `SQLiteDoesNotCloseDB`
  (Close leaves the application's db usable), `SQLiteReadsOffUpdateConn`
  (ReadRows and read-back proceed while an Update holds its connection),
  `SQLiteFailBeforeCommitKeepsNothing`, `SQLiteRequiresWALAndFullSync`,
  `SQLiteSchemaVersionChecked`, `SQLiteCountsWithoutLoading` (Open of a
  store near its limits holds no rows; one reopened below what it holds
  fails Open), `SQLitePagesStopAtBytes`,
  `SQLiteSharesDatabaseWithAppTables`, `CoreModuleHasNoSQLite`.
- default deny: `ZeroAccessRefused` (each owned collection and each
  `Handle*`: Open or the registration fails), `NoPeersRefusesEveryone`,
  `NoPeersAloneOnly`, `SharedCollectionAccessMustBeZero`;
  `GuestsFromAccess` (a State serves guests iff an Access holds Guests),
  `SourcesServeEachPeerItsView` (every source handed the peer, guest and
  member alike, and its refusal), `ViewNeedsPeers`, `OnRefusedGetsReason`;
  `AuthorizeAskedForEveryKind` (each kind and name, members, Nodes and
  guests), `AuthorizeDeniesBeforeHandler` (handler, source and store not
  reached), `AuthorizeErrorAndTimeoutDeny`, `AuthorizeBounded`
  (Authorizing calls at once, never on the read loop, never under the
  update lock: a callback that reads the State does not deadlock),
  `AuthorizeIgnoringCancellation` (a callback that never returns: its
  stream is refused at AuthorizeTimeout, running callbacks stay at
  Authorizing, waiting checks at AuthorizeQueue, more are refused at
  once, and no goroutine is started past those bounds),
  `AuthorizeQueueFullRefuses`,
  `ReplayAskedAgain` (a recorded command's resend is refused once
  Authorize refuses), `RosterChangeRechecksStreams`,
  `ReauthorizeEndsRefusedStreams` (subscription, log subscription,
  channel: `forbidden`, others untouched), `UncheckedStreamSendsNothing`
  (a commit during a slow re-check reaches the stream only after it
  passes), `ReauthorizeReturnsAfterEveryStream` (after each passed or
  ended), `ReauthorizeCancelledKeepsInvalidation`, `TriggersCoalesce`,
  `SecondTriggerDuringSlowCheck` (a check asked before a revocation
  passes after it: the pass is discarded, the new check refuses, nothing
  is sent in between), `StreamOpenedDuringRound` (asked at the current
  pair, sends nothing before passing), `RaiseBeforeTakeDrops` (a hook
  raises between making a page and taking it: the page is dropped, made
  anew after the check, and the peer gets those rows or newer with no
  gap), `DroppedLogBatchResent` (likewise for a log batch: no gap in
  positions), `RaisedNotYetDrained` (a hook pauses a raise while it holds
  the revision lock: nothing is taken for the transport meanwhile, and
  the refused stream sends nothing more), `WriteBlockedHoldsNoLock` (a
  stream's write blocked by flow control: a raise and its checks
  complete meanwhile), `ReauthorizeWithholdsAQueryAnswer`,
  `ReauthorizeWithholdsACommandAnswer` and `ReauthorizeWithholdsAnOutcome`
  (a request whose handler runs, or whose own check is in flight, as its
  peer is revoked and `Reauthorize` returns: no result, `forbidden`; the
  command still commits, and once the peer is authorized again its resend
  gets the recorded outcome without running the handler),
  `ReauthorizeWithholdsARejectionCodedForbidden` (a handler's rejection
  coded `forbidden` after the refusal: the peer gets only the State's
  message),
  `ReauthorizeEndsALogReadBetweenPages` and
  `ReauthorizeEndsABlobReadBetweenChunks` (no page or chunk after the
  revocation, `forbidden`), `ReauthorizeEndsABlobWrite` (no commit, no
  `BlobWritten`, `forbidden`), `ReauthorizeDuringABlockedWrite` (a blob
  read's write held up by flow control: `Reauthorize` returns),
  `ReauthorizeKeepsAuthorizedRequests` (each kind, checked again while
  in flight for a peer still authorized, is answered), `ChannelSendWaitsForCheck` (a handler's `Send`
  while unchecked waits, then arrives once the check passes; refused, it
  fails `ErrForbidden` and the client sees `forbidden`),
  `PeerRoleIsTheCurrentAdmission` (a member promoted on an open
  connection: Authorize and the handler see it as an owner),
  `OpenSubscriptionsReadForTheCurrentRole` (promoted with a row
  subscription through a View and a log subscription open: each page
  after the re-check is read for the owner it is now),
  `LocalDemotionEndsOwnedStreams` (this device demoted: its subscription,
  log subscription and channel end `forbidden`), and
  `WriteBlockedHoldsNoLock` also refuses the blocked stream: it is reset
  and its check goes without the peer reading; `RefusalAnswerBounded` (a
  write completed leaving less credit than the Failure takes, a peer that
  never reads: reset after RequestTimeout, its serving ends, no Failure
  read);
  core `RosterCountRisesOnEveryChange` (device added, renewed, removed,
  revoked, owner added and removed, guests of a share closed, its own
  role changed), `RosterCountRisesOnPeerExpiry` (the periodic
  check finds another device's admission expired),
  `RosterCountUnchangedWithoutAdmissionChange`, `RosterCountAtBoundEndsFeed`,
  `RosterNoGapAtAttach` (Go and TS).
- outcome read-back: `OutcomeReadBackAccepted`, `OutcomeReadBackRejected`
  (digest and answer as recorded), `OutcomeReadBackPending`,
  `OutcomeReadBackUnknown`, `OutcomeReadBackOwnKeyOnly` (another device's
  id under the same bytes is `unknown`), `OutcomeReadBackForbidden` (no
  command registration admits the role; Authorize refuses),
  `OutcomeReadBackNamedCommand` (access to command A revoked, B still
  allowed: A's outcome is `forbidden`, Authorize asked with A's name),
  `OutcomeReadBackPendingWhileBlocked` (a handler blocked holding the
  update lock: read-back answers `pending` at once),
  `OutcomeReadBackPendingToCommitted` (polled across the commit: only
  `pending` then the outcome, never `unknown`),
  `OutcomeReadBackDenyAll` (an Authorize refusing everything: a known,
  a pending and an unknown id all answer `forbidden`, indistinguishably),
  `OutcomeReadBackUnknownAsksEmptyName` (Authorize asked `ReadOutcome`
  with an empty name before `unknown`), `OutcomeReadBackStoreSnapshot`
  (the lookup does not wait for an Update in progress, on MemStore), `OutcomeIDMustBe16Bytes` (another size resets the stream),
  TS `OutcomeLeavesOutbox`, `AnswerBounds` (Go) and TS `RejectionBounds`
  (a code or message out of bounds in a Failure, a command result or a
  read-back breaks the protocol: the command's outcome is unknown, Go
  `ErrOutcomeUnknown` with `ErrInvalidExchange`, TS `Uncertain`; the
  read-back and a query fail `ErrInvalidExchange` / `InvalidExchange`),
  interop read-back Go Node ↔ TS client (the
  digest as Go records it).
- command results: `CommandResultReturnedAndReplayed` (the result
  answered, again on a resend and read back, the handler run once; none
  set answers empty), `CommandResultReachesInFlightDuplicate`,
  `CommandResultNotOnRejection` (a result set before a rejection is
  neither sent nor read back), `CommandResultPastItsBound` (past
  MaxCommandResult: `internal` though the handler returned nil, its
  writes discarded, nothing recorded), `CommandResultsWithinOutcomeBytes`
  (past MaxOutcomeBytes: `busy`, its writes discarded),
  `CommandResultNeedsResultStore` (a store seen as Store and StoreTx
  only: a result set fails `internal`, its writes discarded, nothing
  recorded; a command setting none or an empty one is accepted and read
  back),
  `CommandResultCompatible` (an `Accepted` without a result reads empty;
  an undeclared field beside it is skipped), SQLite `AddsResultColumn`
  (tables made before results keep their outcomes), TS `CommandResult`
  (taken and read back; none from a Node that sets none; past the
  client's maxCommandResult the command is `Uncertain` and its read-back
  breaks the protocol), interop Go Node ↔ TS client (the same result on
  a resend and read back).
- throughput: `BenchmarkCommand` (one small command per round trip),
  `BenchmarkLogStream`, `BenchmarkReadBlob`,
  `BenchmarkWriteBlob` (256 MiB through a Go Node, reporting bytes per
  second and peak heap, at ChunkSize 64 KiB, 1 MiB and 16 MiB); the live path on the SQLite store under load,
  `go/state/sqlitestore/cmd/livebench` (4.1).

`scripts/check-optional.sh` checks that the core module's `go.mod`
requires no SQLite driver, and that the chat example links no symbol matching
`keywire/go/state\.|keywire/go/internal/(stateshared|statepb|statewire)\.`
and keywire-peer does; the main TypeScript bundle holds neither the string
`keywire state entry` nor `StateFull`, and `state/index.ts`'s bundle holds
the string. A test checks that an application not calling `state.Open`
starts no goroutine and allocates nothing of the package at init.

## 9. Decisions

1. Shared collections default to `Owners`; `Admitted` is an explicit
   opt-in (2.6).
2. keywire ships two Go stores, `MemStore` and the SQLite store, and the
   conformance suite (4.1). A persistent store is the SQLite one, in a
   module of its own so that the core gains no dependency; there is no
   file store.
3. TypeScript is a client and shared participant only, in this version
   (1, 3.2).
4. Full outcome storage answers `busy`; capacity is reserved before a
   handler runs and unexpired outcomes are never evicted (2.4).
5. Client mirrors are persisted by the application through consistent,
   checked copies; pending commands through `pendingCommands()` and
   `resume` (2.4, 3.2).
6. A Go store may expose its own transaction to handlers (`Tx.Native`,
   `NativeTx[T]`), atomic with rows and outcomes; keywire ships a SQLite
   store in a separate module, on a `*sql.DB` the application opens, so
   neither the core nor `go/state` depends on a driver (4.1). TypeScript
   has none in this version.
7. Authorization is default deny: `Access` is required everywhere it
   applies, and an optional `Authorize` hook decides per peer for every
   role, at request time and again for open streams on roster changes and
   `Reauthorize` (section 6).
8. A device reads back its own command's outcome by id without the
   payload (`read_outcome`, 2.4); only `accepted` and `rejected` are
   definitive.
9. The State-wide update lock stays in this version. Persistent stores
   serialize their writes anyway (SQLite has one writer), so finer locks
   would buy little; `BenchmarkCommands` is the measure, and a finer lock
   is considered only if it shows the lock, not the store, limiting.
10. The TypeScript outbox is persisted by the application through
    `pendingCommands()` and `resume` (2.4); the library keeps no store of
    its own for it.
11. No client-only Go extension: a Go device that is only a client of a
    Node's State still runs a State, which may declare no collections,
    so that its Network declares the service (an extension stream is
    opened only for a service both ends declare). It reaches the Node
    with `NewClient(ForPeer(n, nodeKey), ...)`; each request opens on the
    Network's best connection at the time, so the Client follows the
    Node across path changes and reconnections. A guest uses its
    connection to the Node (`*keywire.Conn`) as the Opener.
12. A blob's chunk size is one value for an application, stated on each
    blob request and refused when it differs (`chunk_size`). It is not
    negotiated, nor learnt from `Info`. A digest depends on the chunk
    size, so one size keeps a digest a name for content everywhere,
    which is what lets a sink recognize an earlier attempt and name
    equal bytes alike. Stating it on each request makes a misconfigured
    pair fail at once, without the round trip to `Info` that a Go
    client, opening one stream per request, does not make.
13. The whole hash list travels ahead of the chunks, on every attempt.
    The receiver then checks the list against the digest once and each
    chunk on arrival, and hands nothing unverified on. It costs at most
    2 MiB per attempt (128 KiB at the defaults) and needs no tree.
14. Partial uploads are the sink's: where they live, their expiry, and
    whom they may be resumed by. keywire asks for `Held` and trusts it
    for bytes already verified, and calls `Commit` only once every chunk
    is verified.
15. A State speaks one version on the whole service, with no
    negotiation. A peer of another version is told apart by `Failure{version}`, both
    ways. A TypeScript Remote reports it, keeps
    retrying and never closes on it; only "share-ended" closes a Remote.
16. Blob timeouts are two: BlobIdle (30 s) between chunks, so a stalled
    peer frees its slot promptly; and BlobTimeout (1 h) over the whole
    attempt, so that large blobs on slow links finish in one attempt
    while still being bounded.
17. Chunk hashes and digests are plain SHA-256, with no domain prefix, so
    standard tools can compute them.
18. The State wire is open below the Envelope, as protobuf is: a message
    within a body skips the fields it does not declare, and a field
    number keeps its meaning for good (5.6). A release adds an advisory
    field without every device upgrading at once; a field a receiver must
    understand comes with a new version. The Envelope stays closed; a new
    request or answer that starts an exchange of its own may still join
    version 1 (5.6), and a peer that predates it resets that stream as
    malformed. Skipping costs a walk over
    bytes the frame bound already admits, and a request's trailer is
    bounded before its payload is allocated, so admission still decides
    every allocation.
19. Feeds (2.10) are kept in the Node's own store and appended in its
    transactions, not in a source of their own like logs, so an entry
    commits with the change it records and in its order. Each Node keeps
    only its own; a client reaches another Node's through any
    connection, forwarded ones included, and that Node alone authorizes
    and filters. A subscription keeps no queue: it reads from the store,
    or from the feed's tail in memory at the head, so a slow reader never
    holds the writer, and one that takes nothing for FeedStall is cut off
    to resume from its cursor. A reader below the start is told how many
    entries it missed. The filter decides entries one by one on the
    Node; a reader learns how many numbers it passed, never what they
    held. Feeds came as new bodies of version 1, with no new version:
    every device is expected to run a release that knows them, and one
    that does not resets a feed request's stream as malformed (5.6).
