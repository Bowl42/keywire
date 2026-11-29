package keywire

import (
	"sync"
	"time"
)

// syncRunner runs one connection's sync exchanges one at a time, holding
// no goroutine while idle. Asks that come while one runs, or before the
// runner starts, fold into one more run.
type syncRunner struct {
	mu       sync.Mutex
	run      func()
	due      func() bool
	interval time.Duration
	timer    *time.Timer
	running  bool
	again    bool
	stopped  bool
}

// start runs run when asked, now if now is set, and every interval while
// due reports true, until stop.
func (r *syncRunner) start(run func(), due func() bool, interval time.Duration, now bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped || r.run != nil {
		return
	}
	r.run, r.due, r.interval = run, due, interval
	r.timer = time.AfterFunc(interval, r.tick)
	if now || r.again {
		r.again = false
		r.goLocked()
	}
}

func (r *syncRunner) tick() {
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return
	}
	r.timer.Reset(r.interval)
	r.mu.Unlock()
	if r.due() {
		r.ask()
	}
}

// ask has the runner run once more, after any run in progress.
func (r *syncRunner) ask() {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.stopped:
	case r.run == nil || r.running:
		r.again = true
	default:
		r.goLocked()
	}
}

func (r *syncRunner) goLocked() {
	r.running = true
	go r.loop()
}

func (r *syncRunner) loop() {
	for {
		r.run()
		r.mu.Lock()
		if !r.again || r.stopped {
			r.running = false
			r.mu.Unlock()
			return
		}
		r.again = false
		r.mu.Unlock()
	}
}

// stop ends the runner; a run in progress finishes.
func (r *syncRunner) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = true
	if r.timer != nil {
		r.timer.Stop()
	}
}
