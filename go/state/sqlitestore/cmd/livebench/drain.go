package main

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/openvandra/keywire/go/state"
)

// progress is the cursor each subscription has reached, so that after
// the load the scenario can wait for every subscription to take the last
// version of its collection before it stops them. Subscriptions are
// numbered: run r's fast local watcher 2r, its slow one 2r+1, and client
// i's subscription to run r 2·runs + i·runs + r.
type progress struct {
	runs int
	seq  []atomic.Uint64
	wake chan struct{} // capacity 1: a change since the waiter last looked
}

func newProgress(c config) *progress {
	return &progress{runs: c.Runs, seq: make([]atomic.Uint64, 2*c.Runs+c.Clients*c.Runs), wake: make(chan struct{}, 1)}
}

func (p *progress) localIndex(r int, slow bool) int {
	if slow {
		return 2*r + 1
	}
	return 2 * r
}

func (p *progress) clientIndex(i, r int) int { return 2*p.runs + i*p.runs + r }

// reached records that subscription i holds cursor seq.
func (p *progress) reached(i int, seq uint64) {
	p.seq[i].Store(seq)
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// deliveryDrain is how long after the last commit each kind of
// subscriber took to hold its collection's last version, and how many
// subscriptions had not by the deadline.
type deliveryDrain struct {
	Fast, Slow, Clients time.Duration
	Missed              int
}

// finalHeads is the version of each run's last write: its live row's, or
// its tombstone's. Live collections share one version sequence, so a
// page's head may be another collection's later write, which this one's
// subscribers are never woken for; the row is the collection's only one.
func finalHeads(ctx context.Context, st *state.State, runs int) ([]uint64, error) {
	heads := make([]uint64, runs)
	for r := range heads {
		p, err := st.Read(ctx, liveColl(r), 0, 2, 1<<20)
		if err != nil {
			return nil, err
		}
		if p.More || len(p.Rows) > 1 {
			return nil, fmt.Errorf("live collection %s holds more than its one row", liveColl(r))
		}
		for _, row := range p.Rows {
			heads[r] = row.Version
		}
	}
	return heads, nil
}

// wait waits, until deadline at most, for every subscription to reach
// its run's head, timing each kind of subscriber from start.
func (p *progress) wait(ctx context.Context, heads []uint64, start time.Time, deadline time.Duration) deliveryDrain {
	timer := time.NewTimer(deadline)
	defer timer.Stop()
	done := make([]bool, len(p.seq))
	var d deliveryDrain
	for {
		left := 0
		for i := range p.seq {
			if done[i] {
				continue
			}
			r, kind := p.runOf(i)
			if p.seq[i].Load() < heads[r] {
				left++
				continue
			}
			done[i] = true
			took := time.Since(start)
			switch kind {
			case 0:
				d.Fast = max(d.Fast, took)
			case 1:
				d.Slow = max(d.Slow, took)
			default:
				d.Clients = max(d.Clients, took)
			}
		}
		if left == 0 {
			return d
		}
		select {
		case <-p.wake:
		case <-timer.C:
			d.Missed = left
			return d
		case <-ctx.Done():
			d.Missed = left
			return d
		}
	}
}

// runOf is subscription i's run, and its kind: 0 fast local, 1 slow
// local, 2 client.
func (p *progress) runOf(i int) (run, kind int) {
	if i < 2*p.runs {
		return i / 2, i % 2
	}
	return (i - 2*p.runs) % p.runs, 2
}
