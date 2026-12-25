package keywire

import (
	"context"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/openvandra/keywire/go/internal/peers"
	"github.com/openvandra/keywire/go/observe"
)

type peerOptions struct {
	dial   func(context.Context, string, Key) (*Conn, error)
	relay  func(context.Context, string, NodeID) (*Conn, error)
	rtc    func(context.Context, *Conn) (*Conn, error)
	now    func() time.Time
	after  func(time.Duration) <-chan time.Time
	random func() float64
}

type peerDialer struct {
	mu       sync.Mutex
	schedule *peers.Scheduler
	wake     chan struct{}
	done     chan struct{}
	options  peerOptions
	// relayTurn is, for each owner, which of its relays the next round
	// tries: a round tries one, and a failed round moves to the next.
	relayTurn map[[32]byte]int
	// upgrades are the upgradeMember loops running.
	upgrades sync.WaitGroup
}

func (n *Network) initPeers() {
	if n.cfg.Passive {
		return
	}
	opts := peerOptions{now: time.Now, random: rand.Float64}
	if n.cfg.peerOptions != nil {
		opts = *n.cfg.peerOptions
	}
	if opts.dial == nil {
		opts.dial = n.dial
	}
	if opts.relay == nil {
		opts.relay = n.dialRelayed
	}
	if opts.rtc == nil {
		opts.rtc = n.dialRTC
	}
	n.peers = &peerDialer{schedule: peers.New([32]byte(n.cfg.Keypair.Public), opts.now, opts.random), wake: make(chan struct{}, 1), done: make(chan struct{}), options: opts, relayTurn: map[[32]byte]int{}}
	n.peers.schedule.Observe = n.cfg.Observer != nil
}

func (n *Network) peersChanged(key Key, resetAll bool) {
	p := n.peers
	if p == nil {
		return
	}
	p.mu.Lock()
	if resetAll {
		p.schedule.ResetAll()
	} else {
		p.schedule.Closed([32]byte(key))
	}
	p.mu.Unlock()
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (n *Network) dialPeers() {
	p := n.peers
	defer close(p.done)
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	for {
		owners := n.cfg.Roster.Owners()
		snapshot := make([]peers.Owner, 0, min(len(owners), peers.MaxOwners))
		for _, owner := range owners[:min(len(owners), peers.MaxOwners)] {
			if owner.Conflict {
				continue
			}
			direct := n.directNode(owner.NoiseKey) != nil
			snapshot = append(snapshot, peers.Owner{Key: [32]byte(owner.NoiseKey), Endpoints: owner.Endpoints, Live: direct, Indirect: !direct && n.primary(owner.NoiseKey) != nil, Relays: owner.Relays})
		}
		p.mu.Lock()
		// Owners that left take their turns with them.
		for key := range p.relayTurn {
			if !slices.ContainsFunc(snapshot, func(o peers.Owner) bool { return o.Key == key }) {
				delete(p.relayTurn, key)
			}
		}
		p.schedule.Update(snapshot)
		rounds, next := p.schedule.Due()
		p.mu.Unlock()
		for _, round := range rounds {
			workers.Go(func() {
				workCtx := ctx
				var end observe.EndFunc
				failure := ErrUnreachable
				if n.cfg.Observer != nil {
					late := time.Duration(0)
					if !round.Due.IsZero() {
						late = max(0, p.options.now().Sub(round.Due))
					}
					workCtx, end = n.cfg.Observer.Start(ctx, observe.Op{Name: "keywire.connect", Attrs: []observe.Attr{observe.S("peer", Key(round.Key).String()), observe.MS("reason", "keep"), observe.I("acquisition", int64(acquisitionIDs.Add(1))), observe.I("attempt", int64(round.Attempt)), observe.D("delay", round.Delay), observe.D("late", late)}})
					defer func() { end(n.connectEnd(workCtx, failure)) }()
				}
				var candidates []candidate
				for endpoint, ok := round.Next(false); ok; endpoint, ok = round.Next(false) {
					candidates = append(candidates, candidate{dial: func(ctx context.Context) (*Conn, error) {
						return p.options.dial(ctx, endpoint, Key(round.Key))
					}})
				}
				live := n.primary(Key(round.Key))
				if live != nil && live.Peer().Forwarded && n.offersRTC(Key(round.Key)) {
					// The path in use carries the offer of a peer-to-peer one.
					candidates = append(candidates, candidate{dial: func(ctx context.Context) (*Conn, error) {
						return p.options.rtc(ctx, live)
					}})
				}
				// A relay is the least of paths: none is dialed while one is up,
				// and one at a time, in turn.
				tried := ""
				if node, ok := n.cfg.Roster.NodeOf(Key(round.Key)); ok && live == nil && len(round.Relays) > 0 {
					p.mu.Lock()
					url := round.Relays[p.relayTurn[round.Key]%len(round.Relays)]
					p.mu.Unlock()
					tried = url
					for _, url := range []string{url} {
						candidates = append(candidates, candidate{indirect: true, relay: true, dial: func(ctx context.Context) (*Conn, error) {
							return p.options.relay(ctx, url, node)
						}})
					}
				}
				success := false
				if len(candidates) > 0 {
					_, err := racePaths(workCtx, candidates, n.cfg.Observer != nil)
					failure = err
					success = err == nil
				}
				p.mu.Lock()
				p.schedule.Complete(round.Key, success)
				if !success && tried != "" {
					p.relayTurn[round.Key]++
				}
				p.mu.Unlock()
				select {
				case p.wake <- struct{}{}:
				default:
				}
			})
		}
		var timer *time.Timer
		var tick <-chan time.Time
		if !next.IsZero() {
			delay := max(0, next.Sub(p.options.now()))
			if p.options.after != nil {
				tick = p.options.after(delay)
			} else {
				timer = time.NewTimer(delay)
				tick = timer.C
			}
		}
		select {
		case <-n.done:
			if timer != nil {
				timer.Stop()
			}
			return
		case <-p.wake:
		case <-tick:
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

func (n *Network) wakePeers() {
	if n.peers != nil {
		select {
		case n.peers.wake <- struct{}{}:
		default:
		}
	}
}

// The peer-to-peer path to a device that is no Node is first offered over
// an indirect connection after memberFirstOffer, then after each failure
// at a wait that doubles from memberRetryMin to memberRetryMax, jittered
// by ±20%.
const (
	memberFirstOffer = 2 * time.Second
	memberRetryMin   = 30 * time.Second
	memberRetryMax   = 5 * time.Minute
)

// upgradesMember says whether this device offers a peer-to-peer path over
// c, a connection it has just begun to keep: one a Node or relay carries
// to a device that is no Node, which has no endpoints to dial, when the
// offer rule says this side offers. Owners' indirect paths are the peer
// loop's.
func (n *Network) upgradesMember(c *Conn) bool {
	p := c.Peer()
	return n.peers != nil && p.Forwarded && p.Role == RoleMember && n.offersRTC(p.Key)
}

// upgradeMember offers a peer-to-peer path over c while it is the
// connection new streams to its peer take, until one is made, a direct
// connection to the peer appears, or c closes. Offers from all such loops
// together are bounded by rtcSetups.
func (n *Network) upgradeMember(c *Conn) {
	p := n.peers
	defer p.upgrades.Done()
	key := c.Peer().Key
	wait, retry := memberFirstOffer, memberRetryMin
	for {
		var tick <-chan time.Time
		var timer *time.Timer
		jittered := time.Duration(float64(wait) * (0.8 + 0.4*p.options.random()))
		if p.options.after != nil {
			tick = p.options.after(jittered)
		} else {
			timer = time.NewTimer(jittered)
			tick = timer.C
		}
		select {
		case <-tick:
		case <-c.Done():
		case <-n.done:
		}
		if timer != nil {
			timer.Stop()
		}
		select {
		case <-c.Done():
			return
		case <-n.done:
			return
		default:
		}
		if direct := n.primary(key); direct != nil && !direct.Peer().Forwarded {
			return
		}
		wait = retry
		if n.primary(key) != c {
			continue
		}
		if n.rtcOffers.Add(1) > rtcSetups {
			if n.cfg.Observer != nil {
				n.limitObserved("rtc_setups", key)
			}
			n.rtcOffers.Add(-1)
			continue
		}
		// The offer ends with the Network, not with c: the peer retires c
		// once it holds the new connection, which may be before this side
		// has read its last handshake message there. Signaling over c fails
		// by itself if c closes first, and rtcSetupTimeout bounds the rest.
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			select {
			case <-n.done:
			case <-ctx.Done():
			}
			cancel()
		}()
		var end observe.EndFunc
		if n.cfg.Observer != nil {
			ctx, end = n.cfg.Observer.Start(ctx, observe.Op{Name: "keywire.connect", Attrs: []observe.Attr{observe.S("peer", key.String()), observe.MS("reason", "upgrade"), observe.I("acquisition", int64(acquisitionIDs.Add(1)))}})
		}
		_, err := p.options.rtc(ctx, c)
		var outcome observe.End
		if end != nil {
			outcome = n.connectEnd(ctx, err)
		}
		cancel()
		n.rtcOffers.Add(-1)
		if end != nil {
			end(outcome)
		}
		if err == nil {
			return
		}
		retry = min(retry*2, memberRetryMax)
	}
}
