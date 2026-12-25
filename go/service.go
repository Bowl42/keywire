package keywire

import (
	"context"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
)

var serviceTimeout = 5 * time.Second

func (c *Conn) openServiceStream(ctx context.Context, service byte) (*mux.Stream, error) {
	return c.sess.OpenServiceStream(ctx, service)
}

// registerService handlers must hand off the stream without blocking.
func (c *Conn) registerService(service byte, handler func(*mux.Stream)) {
	c.sess.RegisterService(service, handler)
}
