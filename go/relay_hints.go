package keywire

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
)

// MaxRelays bounds a device's complete relay list. Signed records retain
// their two bootstrap URLs for peers predating relay hints.
const MaxRelays = 256
const maxRelayHintBytes = 36 << 10
const relayHintLifetime = 10 * time.Minute

type relayHint struct {
	URLs    []string `json:"urls"`
	TTL     int64    `json:"ttl"`
	Expires int64    `json:"-"`
}

type relayHints struct {
	mu     sync.Mutex
	owners map[Key]relayHint
}

func validRelayList(urls []string) bool {
	return len(urls) <= MaxRelays && len(slices.Compact(slices.Sorted(slices.Values(urls)))) == len(urls) && !slices.ContainsFunc(urls, func(u string) bool { return !ValidEndpoint(u) })
}

// ownerRelays are the relays to reach o at, those it hinted at among them.
// A service, which gives no hints, is given as an Owner too.
func (n *Network) ownerRelays(o Owner) []string {
	urls := slices.Clone(o.Relays)
	n.hints.mu.Lock()
	defer n.hints.mu.Unlock()
	if h, ok := n.hints.owners[o.NoiseKey]; ok {
		if h.Expires <= time.Now().Unix() {
			delete(n.hints.owners, o.NoiseKey)
		} else {
			for _, u := range h.URLs {
				if !slices.Contains(urls, u) && len(urls) < MaxRelays {
					urls = append(urls, u)
				}
			}
		}
	}
	// Registrations already up and faster paths are tried first.
	n.relays.mu.Lock()
	defer n.relays.mu.Unlock()
	slices.SortStableFunc(urls, func(a, b string) int {
		rank := func(u string) time.Duration {
			if e := n.relays.entries[u]; e != nil && e.conn != nil {
				if rtt := e.conn.RTT(); rtt > 0 {
					return rtt
				}
				return time.Nanosecond
			}
			if e := n.relays.entries[u]; e != nil && e.state.RTT > 0 {
				return e.state.RTT
			}
			return time.Duration(1<<63 - 1)
		}
		return cmp.Compare(rank(a), rank(b))
	})
	return urls
}

func (n *Network) relayHint(c *Conn) relayHint {
	role, _, ok := c.Admitted()
	if ok && role == RoleOwner {
		urls := n.relayURLs()
		if urls == nil {
			urls = []string{}
		}
		return relayHint{URLs: urls, TTL: int64(relayHintLifetime / time.Second)}
	}
	return relayHint{URLs: []string{}, TTL: int64(relayHintLifetime / time.Second)}
}

func (n *Network) receiveRelayHint(c *Conn, h relayHint) error {
	_, role, ok := c.Admitted()
	if !ok || h.URLs == nil || !validRelayList(h.URLs) || h.TTL <= 0 || h.TTL > int64(relayHintLifetime/time.Second) {
		return errors.New("keywire: invalid relay hint")
	}
	if role != RoleOwner {
		if len(h.URLs) != 0 {
			return ErrRefused
		}
		return nil
	}
	n.hints.mu.Lock()
	defer n.hints.mu.Unlock()
	if n.hints.owners == nil {
		n.hints.owners = make(map[Key]relayHint)
	}
	// Roster membership bounds the cache, including after owner turnover.
	for key, hint := range n.hints.owners {
		role, _, admitted := n.cfg.Roster.Admit(key)
		if !admitted || role != RoleOwner || hint.Expires <= time.Now().Unix() {
			delete(n.hints.owners, key)
		}
	}
	if _, exists := n.hints.owners[c.peer.Key]; !exists && len(n.hints.owners) >= 32 {
		return ErrRefused
	}
	h.Expires = time.Now().Unix() + h.TTL
	n.hints.owners[c.peer.Key] = h
	return nil
}

func (n *Network) serveRelayHints(c *Conn, st *mux.Stream) {
	if !c.hintServing.CompareAndSwap(false, true) {
		st.Reset(CodeCancel)
		return
	}
	go func() {
		defer c.hintServing.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), rosterSyncTimeout)
		defer cancel()
		stop := context.AfterFunc(ctx, func() { st.Reset(CodeCancel) })
		defer stop()
		select {
		case <-c.tracked:
		case <-ctx.Done():
			return
		}
		if err := n.exchangeRelayHints(c, st, false); err != nil {
			st.Reset(CodeCancel)
		}
	}()
}

func (n *Network) refreshRelayHints(c *Conn) {
	go func() {
		delay := time.Duration(0)
		backoff := time.Second
		for {
			timer := time.NewTimer(delay)
			select {
			case <-c.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			ctx, cancel := context.WithTimeout(context.Background(), rosterSyncTimeout)
			var stopClose func() bool
			st, err := c.openServiceStream(ctx, 9)
			if err == nil {
				stopClose = context.AfterFunc(ctx, func() { st.Reset(CodeCancel) })
				err = n.exchangeRelayHints(c, st, true)
				if err != nil {
					st.Reset(CodeCancel)
				}
			}
			if stopClose != nil {
				stopClose()
			}
			cancel()
			var reset *ResetError
			if errors.As(err, &reset) && reset.Code == mux.CodeRefused {
				delay = 10 * time.Minute
			} else if err == nil {
				delay = time.Minute
				backoff = time.Second
			} else {
				delay = backoff
				backoff = min(backoff*2, time.Minute)
			}
		}
	}()
}
