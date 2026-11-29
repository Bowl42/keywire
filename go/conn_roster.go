package keywire

import "context"

// SyncRoster waits for a complete roster exchange with the device with
// key, over the best connection to it, connecting first as OpenStream
// does. Connections sync the roster on their own as it changes; SyncRoster
// is for a caller that needs the peer's records now, such as a device
// that just paired. It takes at most 10 seconds, or until ctx ends.
func (n *Network) SyncRoster(ctx context.Context, key Key) error {
	if key == n.cfg.Keypair.Public {
		return ErrSelf
	}
	c := n.primary(key)
	if c == nil {
		var err error
		if c, err = n.connect(ctx, key); err != nil {
			return err
		}
	}
	return c.syncRoster(ctx)
}

// syncRoster waits for a complete roster exchange with the peer.
func (c *Conn) syncRoster(ctx context.Context) error {
	if c.sync == nil {
		return ErrRefused
	}
	ctx, cancel := context.WithTimeout(ctx, rosterSyncTimeout)
	defer cancel()
	select {
	case c.sync.slots <- struct{}{}:
		defer func() { <-c.sync.slots }()
	case <-ctx.Done():
		return ctx.Err()
	}
	st, err := c.openServiceStream(ctx, 1)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { st.Reset(CodeCancel) })
	defer stop()
	if err := c.sync.exchange(st, true); err != nil {
		st.Reset(CodeCancel)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	return nil
}
