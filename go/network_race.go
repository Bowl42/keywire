package keywire

import (
	"context"
	"errors"
	"time"
)

const (
	// raceHeadStart is how long direct paths are tried alone before
	// forwarders and Relays join, unless every direct path fails sooner.
	raceHeadStart = 1500 * time.Millisecond
	// An address that does not answer (another network's private address,
	// say) must not hold up the others.
	directAttempt   = 5 * time.Second
	indirectAttempt = 10 * time.Second
)

type closer interface{ Close() error }

type candidateOf[C closer] struct {
	indirect bool
	relay    bool
	dial     func(context.Context) (C, error)
}

type candidate = candidateOf[*Conn]

type raceResult[C closer] struct {
	conn C
	err  error
}

// race tries direct candidates at once and the indirect ones after a head
// start, and returns the first connection made. Those made later are left
// to the Network, which keeps the best of a peer's connections: closing
// one here could leave its peer, which ranked it above the first, with
// neither.
func race[C closer](ctx context.Context, candidates []candidateOf[C]) (C, error) {
	return racePaths(ctx, candidates, false)
}

func racePaths[C closer](ctx context.Context, candidates []candidateOf[C], observing bool) (C, error) {
	var none C
	if len(candidates) == 0 {
		return none, errors.New("keywire: no path to try")
	}
	var observation *raceObservation
	if observing {
		ctx, observation = observeRace(ctx)
	}
	ctx, cancel := context.WithCancel(ctx)
	results := make(chan raceResult[C], len(candidates))
	defer cancel()
	attempt := func(c candidateOf[C]) {
		if ctx.Err() != nil {
			return
		}
		timeout := directAttempt
		if c.indirect {
			timeout = indirectAttempt
		}
		dialCtx, stop := context.WithTimeout(ctx, timeout)
		conn, err := c.dial(dialCtx)
		stop()
		results <- raceResult[C]{conn, err}
	}
	relayQueue := make(chan candidateOf[C], len(candidates))
	for range min(4, len(candidates)) {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case c := <-relayQueue:
					attempt(c)
				}
			}
		}()
	}
	run := func(c candidateOf[C]) {
		if c.relay {
			relayQueue <- c
		} else {
			go attempt(c)
		}
	}
	var direct, indirect []candidateOf[C]
	for _, c := range candidates {
		if c.indirect {
			indirect = append(indirect, c)
		} else {
			direct = append(direct, c)
		}
	}
	for _, c := range direct {
		run(c)
	}
	headStart := time.NewTimer(raceHeadStart)
	defer headStart.Stop()
	pending, directLeft := len(direct), len(direct)
	startIndirect := func() {
		for _, c := range indirect {
			run(c)
		}
		pending += len(indirect)
		indirect = nil
	}
	if directLeft == 0 {
		startIndirect()
	}
	var last error
	for pending > 0 || len(indirect) > 0 {
		select {
		case <-ctx.Done():
			return none, ctx.Err()
		case <-headStart.C:
			startIndirect()
		case r := <-results:
			pending--
			if r.err == nil {
				if observation != nil {
					observation.won.Store(true)
				}
				cancel()
				return r.conn, nil
			}
			last = r.err
			if len(indirect) > 0 && directLeft > 0 {
				directLeft--
				if directLeft == 0 {
					startIndirect()
				}
			}
		}
	}
	cancel()
	if err := ctx.Err(); err != nil && last == nil {
		return none, err
	}
	return none, last
}
