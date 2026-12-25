package group

import (
	"context"
	"errors"

	"github.com/openvandra/keywire/go/consensus"
)

var (
	ErrUnavailable = errors.New("group: operation unavailable")
	ErrFull        = errors.New("group: entry too large")
	ErrOpConflict  = errors.New("group: operation reused for a different command")
)

// Operation identifies retries. Key includes the caller's scope, and Digest
// identifies the command independently of retry metadata.
type Operation struct {
	Key    string
	Digest string
}

// Result is the immutable response to a committed command, including any
// application error. The same response can be delivered to several waiters.
type Result struct {
	Data []byte
	Err  error
}

// Machine is serialized by the group. Its codec and operation ledger belong
// to the application. Queries and preparation must leave state unchanged.
type Machine interface {
	Epoch() consensus.Epoch
	Applied() uint64
	Hash() [32]byte
	Encode() []byte
	// Query returns caller-owned bytes. The caller may modify them after
	// the group releases its lock, so they must be independent of machine
	// state and other query results.
	Query(key string) ([]byte, error)
	// Prepare validates a proposal and returns its operation and any cached
	// response. For an existing key with a different digest, return
	// the operation, &Result{Err: ErrOpConflict}, and a nil error.
	// Submit calls Prepare under the group lock before checking MaxEntrySize.
	// The caller of Submit must bound the proposal size.
	Prepare(proposal []byte) (Operation, *Result, error)
	// Apply advances the index even for empty or invalid entries. Return
	// false for a skipped entry, true for an operation with a result.
	Apply(index uint64, entry []byte) (Operation, Result, bool)
}

// Store owns one group's machine. Decode validates a snapshot without
// installing it. Each mutation is atomic and
// durable on success, including the applied index and operation ledger.
type Store interface {
	New(consensus.Epoch) Machine
	// When state is absent, return nil, nil. Use an untyped nil for the
	// machine so the interface itself is nil.
	Load(context.Context) (Machine, error)
	Decode(snapshot []byte) (Machine, error)
	Drop(context.Context) error
	// Save replaces the entire state. Flush persists a batch of changes.
	Save(context.Context, Machine) error
	Flush(context.Context, Machine) error
}
