package keywire

import (
	"context"
	"sync"
)

type msgPath interface {
	ReadInto(ctx context.Context, buf []byte) ([]byte, error)
	Write(ctx context.Context, b []byte) error
	Close() error
}

// pooledReader is a msgPath that asks for a buffer only once a message
// begins to arrive, so a path waiting for one holds none. get returns an
// empty buffer with room for any wire message.
type pooledReader interface {
	ReadPooled(ctx context.Context, get func() []byte) ([]byte, error)
}

// wireBufs are buffers for one wire message each, lent to connections while
// they read one.
var wireBufs = sync.Pool{New: func() any { b := make([]byte, 0, maxWireMessage); return &b }}
