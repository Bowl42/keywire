package nodekit

import (
	"context"
	"sync"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

// DefaultKnockCooldown is KnockGate.Cooldown's default.
const DefaultKnockCooldown = 10 * time.Second

// KnockGate lets one knock wait at a time, and none for a while after one
// is turned away, so that no one who can reach the Node keeps asking. The
// zero value is ready to use.
type KnockGate struct {
	// Cooldown is how long knocks are refused after one is turned away.
	// DefaultKnockCooldown if zero.
	Cooldown time.Duration
	// Now is the clock, time.Now if nil.
	Now func() time.Time

	mu    sync.Mutex
	busy  bool
	until time.Time
}

// Approve is a keywire.Config.Approve.
type Approve = func(ctx context.Context, p keywire.Pairing) keywire.Approval

// Wrap passes knocks to approve through the gate, and pairings with an
// invite straight to it.
func (g *KnockGate) Wrap(approve Approve) Approve {
	return func(ctx context.Context, p keywire.Pairing) keywire.Approval {
		if p.Method != keywire.PairKnock {
			return approve(ctx, p)
		}
		if !g.enter() {
			return keywire.Approval{}
		}
		var a keywire.Approval
		defer func() { g.leave(a.Allow) }()
		a = approve(ctx, p)
		return a
	}
}

func (g *KnockGate) enter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.busy || g.now().Before(g.until) {
		return false
	}
	g.busy = true
	return true
}

func (g *KnockGate) leave(allowed bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.busy = false
	if !allowed {
		g.until = g.now().Add(orDefault(g.Cooldown, DefaultKnockCooldown, "KnockGate.Cooldown"))
	}
}

func (g *KnockGate) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}
