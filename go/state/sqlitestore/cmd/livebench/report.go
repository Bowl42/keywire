package main

import (
	"fmt"
	"io"
	"runtime"
	"strings"
	"time"
)

func (r *report) print(w io.Writer) error {
	var b strings.Builder
	c := r.Config
	secs := r.Elapsed.Seconds()
	fmt.Fprintf(&b, "platform %s/%s, %d CPUs, %s; %s\n", runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), runtime.Version(), r.Pragmas)
	fmt.Fprintf(&b, "scenario: runs=%d tick=%v cap=%dKiB grow=%dKiB hold=%d small=%v size=%dB clients=%d reconnect=%v duration=%v\n",
		c.Runs, c.Tick, c.CapKiB, c.GrowKiB, c.Hold, c.Small, c.SmallSize, c.Clients, c.Reconnect, c.Duration)
	fmt.Fprintf(&b, "ticks: planned %d, completed %d, late %d; commit drain %v past the planned end\n",
		r.Planned, r.Completed, r.Late, r.Drain.Round(time.Millisecond))
	fmt.Fprintf(&b, "%-16s %v\n", "live-tx", r.LiveTx)
	fmt.Fprintf(&b, "%-16s %v\n", "live-plan", r.LivePlan)
	fmt.Fprintf(&b, "%-16s %v\n", "terminal-tx", r.TermTx)
	fmt.Fprintf(&b, "%-16s %v\n", "terminal-plan", r.TermPlan)
	for i, s := range r.Small {
		fmt.Fprintf(&b, "%-16s %v\n", fmt.Sprintf("small%d-plan", i), s)
	}
	fmt.Fprintf(&b, "%-16s %v\n", "local-delivery", r.LocalDelivery)
	if c.Clients > 0 {
		fmt.Fprintf(&b, "%-16s %v\n", "client-delivery", r.ClientDelivery)
		fmt.Fprintf(&b, "%-16s %v\n", "reconnect", r.Reconnects)
	}
	d, ms := r.Delivery, func(d time.Duration) time.Duration { return d.Round(time.Millisecond) }
	fmt.Fprintf(&b, "delivery drain after the last commit: fast watchers %v, slow watchers %v, clients %v; %d of %d subscriptions missed the %v deadline\n",
		ms(d.Fast), ms(d.Slow), ms(d.Clients), d.Missed, r.Subscribers, c.Drain)
	fmt.Fprintf(&b, "delivered %.1f MiB/s locally (%d watchers), %.1f MiB/s to clients (%d subscriptions)\n",
		float64(r.LocalBytes)/secs/(1<<20), 2*c.Runs, float64(r.ClientBytes)/secs/(1<<20), c.Clients*c.Runs)
	fmt.Fprintf(&b, "memory: sampled peak HeapInuse %d MiB, max RSS %d MiB\n", r.PeakHeap>>20, r.MaxRSS>>20)
	_, err := io.WriteString(w, b.String())
	return err
}
