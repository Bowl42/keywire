package keywire

import (
	"context"
	"time"
)

const rosterRevokeTimeout = 2 * time.Second

func (c *Conn) revoke() {
	if !c.revoking.CompareAndSwap(false, true) {
		return
	}
	c.sess.RestrictToRoster()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), rosterRevokeTimeout)
		defer cancel()
		stop := context.AfterFunc(ctx, func() { _ = c.Close() })
		defer stop()
		defer func() { _ = c.Close() }()
		select {
		case c.sync.slots <- struct{}{}:
			defer func() { <-c.sync.slots }()
		case <-ctx.Done():
			return
		case <-c.Done():
			return
		}
		st, err := c.openServiceStream(ctx, 1)
		if err == nil {
			c.sync.runContext(ctx, st, true)
		}
	}()
}
