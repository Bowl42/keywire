package state

import (
	"context"
	"errors"

	keywire "github.com/openvandra/keywire/go"
)

// Store persists rows and command outcomes. It holds no policy: modes,
// tombstone counts, retention, clocks and outcome age are the State's,
// which calls the store accordingly. Update calls are serialized by the
// State; reads may run concurrently with them. storetest checks a Store.
type Store interface {
	// Open returns the store's epoch, creating it if new.
	Open(ctx context.Context) (epoch [16]byte, err error)
	// Update runs fn in one transaction and returns nil once committed.
	// fn's error, or any other failed commit, keeps nothing; an error
	// wrapping ErrIndeterminate means the commit may or may not have
	// happened.
	Update(ctx context.Context, fn func(StoreTx) error) error
	// ReadRows returns rows of collection with version > after, in version
	// order, from one committed snapshot: at most limit, and stopping
	// before ids and data exceed maxBytes, but at least one if any.
	// Tombstones included.
	ReadRows(ctx context.Context, collection string, after uint64, limit, maxBytes int) (Page, error)
	// Outcome reads key's recorded outcome from one committed snapshot,
	// writing nothing. It never waits for an Update in progress: it sees
	// the state before that Update commits, or after, never part of it.
	Outcome(ctx context.Context, key CommandKey) (Outcome, bool, error)
	Close() error
}

// NativeStoreTx is a StoreTx with a transaction of the store's own, which
// command handlers and Update functions reach through Tx.Native to write
// an application's records atomically with rows and outcomes
// (spec/state.md, 4.1).
type NativeStoreTx interface {
	StoreTx
	// Native returns a handle on the store's own transaction, the same
	// one for the whole Update.
	Native() any
	// SealNative ends the handle: every later call on it fails ErrTxDone.
	// The State calls it right after the function that got the Tx
	// returns, before it records the outcome or commits; the store calls
	// it again before committing in any case. It is idempotent and never
	// fails.
	SealNative()
}

// StoreTx is one transaction of a Store.
type StoreTx interface {
	// Get returns id's row, tombstones included, as of the transaction's
	// own writes.
	Get(collection, id string) (Row, bool, error)
	// Put writes r, assigning and returning the next version; r.Version is
	// ignored. A tombstone is kept even for an id the store does not hold:
	// a shared deletion must outlive a reopen to refuse older writes.
	Put(collection string, r Row) (uint64, error)
	// Purge drops a tombstone; the floor becomes at least its version.
	Purge(collection, id string) error
	// Discard drops every row of collection locally, writing no
	// tombstones; head and floor both become the old head plus one.
	Discard(collection string) error
	// Drop removes collection whole: its rows and tombstones, writing no
	// tombstones, and its place among the collections held, so it no
	// longer counts toward the store's limits. Head and the store's drop
	// floor both become the old head plus one; a collection not held,
	// and every collection created afterwards, reads with the drop floor
	// as its floor. A collection the store does not hold is left as it
	// is, consuming no version. ErrFull at the version cap.
	Drop(collection string) error
	// Tombstones counts the tombstones held.
	Tombstones(collection string) (int, error)
	// OldestTombstone is the id of the tombstone of the lowest version.
	OldestTombstone(collection string) (string, bool, error)
	Outcome(key CommandKey) (Outcome, bool, error)
	PutOutcome(key CommandKey, o Outcome) error
	// Outcomes counts the outcomes held.
	Outcomes() (int, error)
	// DropOutcomes drops at most max outcomes with At < before, oldest
	// first, and returns how many it dropped.
	DropOutcomes(before uint64, max int) (int, error)
	DropAllOutcomes() error
	OutcomeMeta() (OutcomeMeta, bool, error)
	SetOutcomeMeta(m OutcomeMeta) error
}

// ResultStore is a Store that keeps command results (Call.SetResult)
// with their outcomes. A State takes results only from a store whose
// Store and StoreTx both implement it (ResultStoreTx); with any other, a
// handler setting a result fails (spec/state.md, 4.1).
type ResultStore interface {
	Store
	// OutcomeResult is Outcome with the outcome's result: nil if it has
	// none. The caller must not modify it.
	OutcomeResult(ctx context.Context, key CommandKey) (Outcome, []byte, bool, error)
}

// ResultStoreTx is the StoreTx of a ResultStore. PutOutcome records no
// result, replacing any; the counts of StoreTx are unchanged, and the
// bytes of the results held are counted beside them.
type ResultStoreTx interface {
	StoreTx
	// OutcomeResult is Outcome with the outcome's result: nil if it has
	// none. The caller must not modify it.
	OutcomeResult(key CommandKey) (Outcome, []byte, bool, error)
	// PutOutcomeResult is PutOutcome recording result with o; it may keep
	// result, which the caller does not modify afterwards.
	PutOutcomeResult(key CommandKey, o Outcome, result []byte) error
	// OutcomeResultBytes are the bytes of the results held.
	OutcomeResultBytes() (int, error)
	// DropOutcomeResults is DropOutcomes, returning also the bytes of the
	// results of the outcomes it dropped.
	DropOutcomeResults(before uint64, max int) (count, resultBytes int, err error)
}

// OutcomeMeta is what a State keeps of its outcomes beside them.
type OutcomeMeta struct {
	// Epoch is the outcome_epoch.
	Epoch [16]byte
	// StoreEpoch is the store epoch it was drawn for.
	StoreEpoch [16]byte
	// Clock is the outcome clock, in ms.
	Clock uint64
	// AgeMs is the OutcomeAge last served under.
	AgeMs uint64
}

// Page is rows of one collection from one committed snapshot.
type Page struct {
	Epoch       [16]byte
	Floor, Head uint64
	Rows        []Row
	More        bool
}

// Row is one row of a collection.
type Row struct {
	ID      string
	Version uint64
	Data    []byte
	Deleted bool
	// Stamp is zero for owned rows.
	Stamp Stamp
}

// Stamp is a shared row's write clock and writer (spec/state.md, 2.6).
type Stamp struct {
	TimeMs  uint64
	Counter uint32
	Writer  keywire.Key
}

// CommandKey identifies a command: ids are chosen by clients, so they are
// scoped to the device that sent them.
type CommandKey struct {
	Peer keywire.Key
	ID   [16]byte
}

// Outcome is a command's recorded answer.
type Outcome struct {
	// Name is the command's name, for authorizing a read-back.
	Name     string
	Digest   [32]byte
	Rejected bool
	Code     string
	Message  string
	// At is the outcome clock, in ms, at the commit that recorded it.
	At uint64
}

// Tx is what Update and command handlers get.
type Tx interface {
	// Get returns a live row's data, as of the transaction's own writes.
	// The caller must not modify it.
	Get(collection, id string) ([]byte, bool, error)
	// Put writes a row, copying data; ErrFull past TxRows or TxBytes.
	Put(collection, id string, data []byte) error
	Delete(collection, id string) error
	// Drop removes an owned collection whole, persistent or live: its
	// rows, its tombstones and its place among the store's collections,
	// so it no longer counts toward the store's limits. Every cursor
	// taken on it before resets to no rows, even once the name is
	// written again. On a shared collection it fails ErrForbidden; on
	// one the store does not hold it does nothing. It writes no row, so
	// TxRows and TxBytes do not bound it: its cost is in proportion to
	// the rows it removes (spec/state.md, 4.1).
	Drop(collection string) error
	// Append appends data to a declared feed, copying it, at the feed's
	// next sequence number: it commits with the update or not at all,
	// and its subscribers learn of it once committed. Retention trims
	// the feed in the same transaction. ErrFull past TxRows or TxBytes
	// (it counts as a row of its data) or the store's limits.
	Append(feed string, data []byte) (FeedEntry, error)
	// DropFeed removes a declared feed whole; its readers reset, and
	// written again it starts over under a new epoch. Nothing on a feed
	// the store does not hold.
	DropFeed(feed string) error
	// FeedHead is a declared feed's cursor at its head as of the
	// transaction's own writes: its epoch, and the last number appended
	// (0 for a feed the store does not hold). Read beside the rows it
	// reads, it is where a subscription resumes to be sent exactly what
	// commits after them. It holds only if the update commits.
	FeedHead(feed string) (FeedCursor, error)
	// Native returns the store's own transaction handle, or nil if the
	// store has none. It is valid only until the function given the Tx
	// returns; then every call on it fails ErrTxDone.
	Native() any
}

// NativeTx returns tx's native handle as T, if the store has one of that
// type: state.NativeTx[*sqlitestore.Tx](call.Tx).
func NativeTx[T any](tx Tx) (T, bool) {
	n, ok := tx.Native().(T)
	return n, ok
}

// Errors, matched with errors.Is.
var (
	// ErrFull is a write past a limit.
	ErrFull = errors.New("keywire: state full")
	// ErrNotFound is a collection, command, query, log, blob or channel no
	// declaration or registration matches.
	ErrNotFound = errors.New("keywire: state name not found")
	// ErrForbidden is a request the device's or the peer's role does not
	// allow, or an operation a collection's mode does not allow.
	ErrForbidden = errors.New("keywire: state request forbidden")
	// ErrOutcomeUnknown is a command whose answer was lost after it was
	// sent: it may have run, and may be sent again with its id.
	ErrOutcomeUnknown = errors.New("keywire: state command outcome unknown")
	// ErrInvalidExchange is a peer breaking the protocol.
	ErrInvalidExchange = errors.New("keywire: invalid state exchange")
	// ErrNotReady is a shared collection before the State is attached.
	ErrNotReady = errors.New("keywire: state not ready")
	// ErrIndeterminate is a commit that may or may not have happened.
	ErrIndeterminate = errors.New("keywire: state commit indeterminate")
	// ErrStopped is a State that stopped: it must be closed and opened
	// again.
	ErrStopped = errors.New("keywire: state stopped")
	// ErrTxDone is a native transaction handle used after the function
	// given its Tx returned.
	ErrTxDone = errors.New("keywire: state native transaction done")
	// ErrClosed is what a closed local subscription returns.
	ErrClosed = errors.New("keywire: state subscription closed")
)

// Rejection is a command's, query's or channel's refusal by the
// application. A command's is recorded like any outcome.
type Rejection struct{ Code, Message string }

func (r *Rejection) Error() string { return "keywire: state rejected: " + r.Code + ": " + r.Message }

// Failure is a request the serving State refused or could not answer.
type Failure struct {
	Code, Message string
	// Supported, with Code "version", are the versions the Node speaks:
	// one that speaks only older ones runs an older State.
	Supported []uint32
}

func (f *Failure) Error() string { return "keywire: state failure: " + f.Code + ": " + f.Message }
