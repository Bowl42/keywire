package keywire

import (
	"context"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"slices"
	"time"
)

// PathRTT tunes how new streams to a peer move between its paths by
// measured round-trip time (spec/paths.md, Measured paths). New streams
// take the path the class rule picks until another is measured clearly
// faster, by at least MinGain and MinPercent percent, through all of
// Window; then they take that one until another is clearly faster than
// it in turn. While a peer is in use, the device also brings up forwarded
// paths to it through other Nodes, to measure them. A zero field takes
// its default.
type PathRTT struct {
	// Managed allows two owner Nodes to retain additional relay connections
	// and lease a preference for new streams. Requires measured paths.
	Managed bool
	// Disabled keeps new streams on the class rule alone: this device
	// brings up no path beside the one in use, keeps no forwarded one
	// below the best, and states no measured paths feature, as a device
	// older than this field.
	Disabled bool
	// Alternates bounds the Node-forwarded connections this device keeps
	// of its own to one peer beside the best, the one new streams take
	// included: default 2, at most 4. Both ends may keep as many, beside
	// the best and the 2 a peer may have going away, so 1 + 2×Alternates +
	// 2 must be at most Limits.PeerConns.
	Alternates int
	// MinGain and MinPercent are how much faster a path must be measured
	// than the one in use for new streams to move to it: by both MinGain
	// and MinPercent percent of the round trip in use. Defaults 20 ms and
	// 30; MinPercent at most 90.
	MinGain    time.Duration
	MinPercent int
	// Window is how long a path must stay clearly faster before new
	// streams move to it: default 10 s, at least 2 s.
	Window time.Duration
}

// DefaultPathRTT returns the settings a zero PathRTT field takes.
func DefaultPathRTT() PathRTT {
	return PathRTT{Alternates: 2, MinGain: 20 * time.Millisecond, MinPercent: 30, Window: 10 * time.Second}
}

const (
	maxAlternates = 4
	maxMinPercent = 90
	// measureEvery is how often paths are measured and compared, and how
	// often a peer with several paths is pinged on each.
	measureEvery = 2 * time.Second
	// A path's round trip is the median of its last rttSamples samples,
	// once it has minSamples.
	rttSamples = 5
	minSamples = 3
	// inUseFor is how long after this device last opened a stream to a
	// peer it counts as in use: while it is, forwarded paths are brought
	// up beside the one in use, and the one chosen is kept.
	inUseFor = 5 * time.Minute
	// alternateIdle, beyond the window, is how long an alternate of this
	// device's that carries nothing and is not chosen is kept.
	alternateIdle = 20 * time.Second
	// A peer's paths are looked for again after exploreFirst, doubling to
	// exploreMax while none is found faster, jittered by ±20%.
	exploreFirst = 5 * time.Minute
	exploreMax   = time.Hour
	// maxPathDials bounds the dials bringing up alternates at once.
	maxPathDials = 4
)

func (p *PathRTT) normalize(peerConns int) error {
	d := DefaultPathRTT()
	if p.Alternates < 0 || p.MinGain < 0 || p.MinPercent < 0 || p.Window < 0 {
		return errors.New("keywire: PathRTT fields must not be negative")
	}
	if p.Alternates == 0 {
		p.Alternates = d.Alternates
	}
	if p.MinGain == 0 {
		p.MinGain = d.MinGain
	}
	if p.MinPercent == 0 {
		p.MinPercent = d.MinPercent
	}
	if p.Window == 0 {
		p.Window = d.Window
	}
	if p.Alternates > maxAlternates || 1+2*p.Alternates+maxDraining > peerConns {
		return errors.New("keywire: PathRTT.Alternates must be at most 4, and 1 + 2×Alternates + 2 at most Limits.PeerConns")
	}
	if p.MinPercent > maxMinPercent {
		return errors.New("keywire: PathRTT.MinPercent must be at most 90")
	}
	if p.Window < measureEvery {
		return errors.New("keywire: PathRTT.Window must be at least 2 s")
	}
	return nil
}

// faster reports whether a round trip of fast is clearly faster than one
// of slow.
func (p *PathRTT) faster(fast, slow time.Duration) bool {
	return slow-fast >= p.MinGain && fast*100 <= slow*time.Duration(100-p.MinPercent)
}

// rttWindow holds a connection's last round-trip samples.
type rttWindow struct {
	samples [rttSamples]time.Duration
	n, next int
	// seen is the session's sample count last taken.
	seen uint64
}

func (w *rttWindow) take(sample time.Duration, count uint64) {
	if count == w.seen {
		return
	}
	w.seen = count
	w.samples[w.next] = sample
	w.next = (w.next + 1) % rttSamples
	w.n = min(w.n+1, rttSamples)
}

// estimate is the median of the samples, once there are enough: one
// sample far off either way moves it little.
func (w *rttWindow) estimate() (time.Duration, bool) {
	if w.n < minSamples {
		return 0, false
	}
	s := w.samples
	sorted := s[:w.n]
	slices.Sort(sorted)
	return sorted[w.n/2], true
}

// pathPeer is what a Network keeps of a peer to choose among its paths.
type pathPeer struct {
	// used is when this device last opened a stream to the peer.
	used time.Time
	// chosen is the connection new streams take while it stays usable,
	// once measured clearly faster than the one before; nil leaves the
	// class rule's choice.
	chosen        *Conn
	lease         time.Time
	testingRelay  bool
	guardUntil    time.Time
	choiceChanged bool
	// rival has been measured clearly faster than the one in use since
	// rivalSince.
	rival      *Conn
	rivalSince time.Time
	// Forwarded paths are looked for again from exploreAfter, after a
	// wait of exploreWait.
	exploreAfter time.Time
	exploreWait  time.Duration
}

// pathPeerLocked is key's pathPeer, made if need be.
func (n *Network) pathPeerLocked(key Key) *pathPeer {
	p := n.paths[key]
	if p == nil {
		p = &pathPeer{exploreWait: exploreFirst}
		n.paths[key] = p
	}
	return p
}

// pathUsed notes that this device opens a stream to key.
func (n *Network) pathUsed(key Key) {
	if n.cfg.PathRTT.Disabled {
		return
	}
	n.mu.Lock()
	n.pathPeerLocked(key).used = time.Now()
	n.mu.Unlock()
}

// pathInUse reports whether this device opened a stream to key within
// inUseFor.
func (n *Network) pathInUse(key Key) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	p := n.paths[key]
	return p != nil && time.Since(p.used) < inUseFor
}

// retiringLocked includes the interval between queuing an idle release
// and issuing GOAWAY outside the network lock.
func (c *Conn) retiringLocked() bool {
	return c.idleRetiring || c.sess.GoingAway()
}

// usableLocked reports whether new streams may take c: a live path to a
// device, on which no GOAWAY went either way, that is not silent.
func (n *Network) usableLocked(c *Conn) bool {
	return n.peerConnLocked(c) && !c.retiringLocked() && !silent(c)
}

// classChoice is the class rule's choice among usable connections to one
// peer: the best class, and of equal classes the newest. Transit needs
// an explicit lease and cannot serve as a fallback.
func classChoice(conns []*Conn) *Conn {
	var best *Conn
	for _, c := range conns {
		if c.second != "" {
			continue
		}
		if best == nil || pathClass(c) > pathClass(best) || pathClass(c) == pathClass(best) && c.order > best.order {
			best = c
		}
	}
	return best
}

// anchorOf is the best of conns as both ends rank them (outranks).
func anchorOf(conns []*Conn) *Conn {
	var best *Conn
	for _, c := range conns {
		if best == nil || outranks(c, best) {
			best = c
		}
	}
	return best
}

// alternate reports whether c, a connection below the best to its peer,
// is kept as an alternate rather than retired: Node-forwarded, and
// between two owner Nodes (shared) only where both stated the feature.
func (n *Network) alternate(c *Conn, shared bool) bool {
	return n.alternateFor(c, shared, c.peer.Relayed && n.isOwner())
}

// alternateFor uses the owner check made before locking the network.
func (n *Network) alternateFor(c *Conn, shared, owner bool) bool {
	if owner && c.peer.Relayed && n.negotiatedManaged(c) {
		return true
	}
	return !n.cfg.PathRTT.Disabled && nodeForwarded(c.peer) && (!shared || c.features&featureAlternates != 0)
}

// measurePaths measures, compares and looks for the paths of the peers
// in use until the Network closes.
func (n *Network) measurePaths() {
	tick := time.NewTicker(measureEvery)
	defer tick.Stop()
	for {
		select {
		case <-n.done:
			return
		case <-tick.C:
		}
		n.measurePathsOnce(time.Now())
	}
}

// exploration is a look for forwarded paths to key: at most room of
// them, through Nodes other than those in avoid, each of which must be
// reached faster than below.
type exploration struct {
	key   Key
	room  int
	below time.Duration
	avoid map[string]bool
}

// measurePathsOnce takes each peer's new round-trip samples, has new
// streams move to a path measured clearly faster for long enough,
// releases idle alternates, and starts looking for forwarded paths where
// a peer in use has room for them.
func (n *Network) measurePathsOnce(now time.Time) {
	owner := n.isOwner()
	pr := &n.cfg.PathRTT
	var measure, release []*Conn
	var explore []exploration
	moved := false
	n.mu.Lock()
	byKey := make(map[Key][]*Conn, len(n.paths))
	for c := range n.conns {
		if _, ok := n.paths[c.peer.Key]; ok && n.peerConnLocked(c) {
			byKey[c.peer.Key] = append(byKey[c.peer.Key], c)
		}
	}
	for key, p := range n.paths {
		conns := byKey[key]
		var usable []*Conn
		for _, c := range conns {
			c.rtts.take(c.sess.RTTSample())
			if !c.retiringLocked() && !silent(c) {
				usable = append(usable, c)
			}
		}
		inUse := now.Sub(p.used) < inUseFor
		p.expire(now)
		if p.chosen != nil && (!inUse && p.lease.IsZero() && !now.Before(p.guardUntil) || !slices.Contains(usable, p.chosen)) {
			// Unused for long, the choice lapses and the alternates idle
			// out; a peer in use again looks for them at once.
			if !inUse {
				p.exploreAfter, p.exploreWait = time.Time{}, exploreFirst
			}
			p.chosen.pathUsed = now
			p.clearChoice()
		}
		// Recovery must preempt a relay even when no new stream is opened.
		cur := classChoice(usable)
		if n.relayPreempted(p, cur) {
			p.clearChoice()
		}
		if p.choiceChanged {
			moved = true
			p.choiceChanged = false
		}
		// A pending registration still owns this peer's probe slot across reconnects.
		if len(conns) == 0 && !inUse && !p.testingRelay {
			delete(n.paths, key)
			continue
		}
		if p.chosen != nil {
			cur = p.chosen
		}
		// A transit-only peer can still supply samples. Without a lease
		// there is no primary or anchor to protect from idle retirement.
		var anchor *Conn
		if cur != nil {
			cur.pathUsed = now
			anchor = anchorOf(usable)
		}
		if inUse && len(usable) > 1 {
			for _, c := range usable {
				if keepAliveFor(c.peer, n.cfg.Limits.KeepAlive) > measureEvery {
					measure = append(measure, c)
				}
			}
		}
		if cur != nil && inUse && p.lease.IsZero() && n.comparePathsLocked(p, cur, usable, now) {
			moved = true
		}
		mine := 0
		for _, c := range conns {
			// Preserve native paths when all potential fallbacks are silent.
			if cur == nil && c.second == "" {
				continue
			}
			// The chosen one counts too, as retire counts it.
			if !c.dialer || c == anchor || c.retiringLocked() || !n.alternateFor(c, false, owner) {
				continue
			}
			if c != p.chosen && now.Sub(c.pathUsed) >= pr.Window+alternateIdle && c.sess.StreamCount() == 0 {
				c.idleRetiring = true
				release = append(release, c)
				continue
			}
			mine++
		}
		if cur == nil {
			continue
		}
		if x, ok := n.exploreLocked(key, p, anchor, cur, conns, mine, owner, inUse, now); ok {
			explore = append(explore, x)
		}
	}
	gate := n.idleReleaseGate
	n.mu.Unlock()
	if gate != nil {
		for _, c := range release {
			gate(c)
		}
	}
	for _, c := range measure {
		c.sess.Measure(2 * measureEvery)
	}
	for _, c := range release {
		if c.observer != nil {
			c.terminalObserved("idle")
		}
		c.sess.GoAway()
	}
	for _, x := range explore {
		n.explorePaths(x)
	}
	if moved {
		n.peersMoved()
	}
}

// comparePathsLocked has new streams to p's peer move from cur to the
// fastest of usable once it has been measured clearly faster than cur
// through the window, and reports whether they moved.
func (n *Network) comparePathsLocked(p *pathPeer, cur *Conn, usable []*Conn, now time.Time) bool {
	pr := &n.cfg.PathRTT
	slow, ok := cur.rtts.estimate()
	var best *Conn
	var fast time.Duration
	if ok {
		for _, c := range usable {
			// Managed relay probes require explicit promotion. Native
			// forwarding and legacy RTT comparisons remain independent.
			if c.peer.Relayed && n.negotiatedManaged(c) {
				continue
			}
			if rtt, ok := c.rtts.estimate(); ok && c.second == "" && c != cur && (best == nil || rtt < fast) {
				best, fast = c, rtt
			}
		}
	}
	if best == nil || !pr.faster(fast, slow) {
		p.rival = nil
		return false
	}
	if p.rival != best {
		p.rival, p.rivalSince = best, now
		return false
	}
	if now.Sub(p.rivalSince) < pr.Window {
		return false
	}
	p.guardUntil = time.Time{}
	p.chosen, p.rival = best, nil
	best.pathUsed = now
	// What was found pays off: look again soon.
	p.exploreWait = exploreFirst
	return true
}

// exploreLocked decides whether to look for forwarded paths to key now:
// while it is in use, once the path in use is measured, with room for
// alternates of this device's own and, between two owner Nodes, where the
// best connection states the feature, so that the peer keeps them.
func (n *Network) exploreLocked(key Key, p *pathPeer, anchor, cur *Conn, conns []*Conn, mine int, owner, inUse bool, now time.Time) (exploration, bool) {
	pr := &n.cfg.PathRTT
	if !inUse || anchor == nil || now.Before(p.exploreAfter) || mine >= pr.Alternates {
		return exploration{}, false
	}
	shared := owner && anchor.peer.Role == RoleOwner
	if shared && anchor.features&featureAlternates == 0 {
		return exploration{}, false
	}
	slow, ok := cur.rtts.estimate()
	if !ok {
		return exploration{}, false
	}
	// A path through a Node takes at least the round trip to that Node.
	below := min(slow-pr.MinGain, slow*time.Duration(100-pr.MinPercent)/100)
	if below <= 0 {
		return exploration{}, false
	}
	avoid := map[string]bool{}
	for _, c := range conns {
		if nodeForwarded(c.peer) && c.via != "" {
			avoid[c.via] = true
		}
	}
	wait := p.exploreWait
	p.exploreAfter = now.Add(time.Duration(float64(wait) * (0.8 + 0.4*rand.Float64())))
	p.exploreWait = min(2*wait, exploreMax)
	return exploration{key: key, room: pr.Alternates - mine, below: below, avoid: avoid}, true
}

// explorePaths dials x.key through the Nodes reached fastest, at most
// x.room of them, each in the background. The connections made are
// tracked as any other, and kept as alternates (retire).
func (n *Network) explorePaths(x exploration) {
	type via struct {
		c   *Conn
		rtt time.Duration
	}
	var vias []via
	for _, c := range n.forwarders(x.key) {
		key := c.peer.Key
		if x.avoid[hex.EncodeToString(key[:])] {
			continue
		}
		rtt := c.RTT()
		n.mu.Lock()
		if e, ok := c.rtts.estimate(); ok {
			rtt = e
		}
		n.mu.Unlock()
		if rtt > 0 && rtt < x.below {
			vias = append(vias, via{c, rtt})
		}
	}
	slices.SortFunc(vias, func(a, b via) int { return int(a.rtt - b.rtt) })
	for _, v := range vias[:min(len(vias), x.room)] {
		if n.pathDials.Add(1) > maxPathDials {
			n.pathDials.Add(-1)
			return
		}
		go func() {
			defer n.pathDials.Add(-1)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() {
				select {
				case <-n.done:
					cancel()
				case <-ctx.Done():
				}
			}()
			_, _ = n.dialVia(ctx, v.c, x.key)
		}()
	}
}
