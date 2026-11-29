package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"
)

// TestSmoke runs a one-second scenario with every part in it: terminal
// writes after a hold, small writers, and clients that reconnect.
func TestSmoke(t *testing.T) {
	c, err := parse(strings.Fields("-duration 1s -runs 2 -tick 20ms -cap 8 -grow 4 -hold 1 -small 50ms -clients 2 -reconnect 300ms"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	r, err := run(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := r.print(&out); err != nil {
		t.Fatal(err)
	}
	t.Log("\n" + out.String())
	if r.Planned == 0 || r.Completed != r.Planned {
		t.Errorf("completed %d of %d planned ticks", r.Completed, r.Planned)
	}
	for name, s := range map[string]summary{
		"live": r.LivePlan, "terminal": r.TermPlan, "small": r.Small[0],
		"local delivery": r.LocalDelivery, "client delivery": r.ClientDelivery, "reconnects": r.Reconnects,
	} {
		if s.N == 0 {
			t.Errorf("no %s samples", name)
		}
	}
	if r.Delivery.Missed != 0 {
		t.Errorf("%d subscriptions missed their last versions", r.Delivery.Missed)
	}
	if r.ClientBytes == 0 || r.LocalBytes == 0 {
		t.Errorf("delivered %d bytes locally, %d to clients", r.LocalBytes, r.ClientBytes)
	}
}

// TestDeliveryDrain delays every batch the fast watchers and the clients
// take, so their last deliveries come after the last commit: the
// scenario waits for them, counts them, and reports the wait apart from
// the commit drain.
//
// The bounds hold on any runner, however slow its disk. Each run's last
// write is planned at the load's end and commits after it, and every
// subscription holds it only a delay after taking it, so the delivery
// drain, timed from the load's end, is at least the delay less how late
// the load ended. The commit drain ends before the load does.
func TestDeliveryDrain(t *testing.T) {
	const delay = 200 * time.Millisecond
	c, err := parse(strings.Fields("-duration 1s -runs 2 -tick 20ms -cap 8 -grow 4 -small 50ms -clients 1 -reconnect 300ms"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	c.delay = delay
	r, err := run(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	late := r.loadEnd - c.Duration
	d := r.Delivery
	if d.Missed != 0 || d.Fast < delay-late || d.Clients < delay-late {
		t.Errorf("delivery drain %+v, want every subscription within the deadline, at least %v after the load's end", d, delay-late)
	}
	if r.LocalDelivery.Max < delay || r.ClientDelivery.Max < delay {
		t.Errorf("delivery max: local %v, clients %v; want at least %v", r.LocalDelivery.Max, r.ClientDelivery.Max, delay)
	}
	if r.Drain > late {
		t.Errorf("commit drain %v counts the delivery delay: the load ended %v past its planned end", r.Drain, late)
	}
}

// TestDeliveryDrainDeadline counts the subscriptions that have not taken
// their last versions by the drain deadline.
func TestDeliveryDrainDeadline(t *testing.T) {
	c, err := parse(strings.Fields("-duration 1s -runs 2 -tick 20ms -cap 8 -grow 4 -small 50ms -drain 100ms"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	c.delay = 500 * time.Millisecond
	r, err := run(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	if r.Delivery.Missed == 0 {
		t.Errorf("delivery drain %+v, want missed subscriptions", r.Delivery)
	}
}

// TestClientFailsAtEnd fails every client as the load ends, while the
// drain decides whether to run: under -race, the scenario's error is read
// only once its writers are joined.
func TestClientFailsAtEnd(t *testing.T) {
	c, err := parse(strings.Fields("-duration 1s -runs 2 -tick 20ms -cap 8 -grow 4 -small 50ms -clients 2 -reconnect 300ms"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	c.failAtEnd = true
	if _, err := run(t.Context(), c); err == nil || !strings.Contains(err.Error(), "failed at the load's end") {
		t.Fatalf("run: %v, want the clients' failure", err)
	}
}

func TestFlagsChecked(t *testing.T) {
	for _, args := range []string{
		"-runs 0", "-runs 49", "-tick 0s", "-cap 512", "-cap 8 -grow 9", "-hold -1",
		"-small 0s", "-small 1ms,1ms,1ms,1ms,1ms,1ms,1ms,1ms,1ms", "-small x",
		"-clients 65", "-reconnect 10ms", "-pool 1", "-duration 10ms", "-drain 1ms", "extra",
		"-small " + strings.Repeat("1ms,", 1<<16) + "1ms",
	} {
		if _, err := parse(strings.Fields(args), io.Discard); err == nil {
			t.Errorf("%q accepted", args)
		}
	}
	if c, err := parse([]string{"-small", "1ms,2ms,3ms,4ms,5ms,6ms,7ms,8ms"}, io.Discard); err != nil || len(c.Small) != maxSmall {
		t.Errorf("8 intervals: %v, %v", c.Small, err)
	}
	if c, err := parse([]string{"-small", ""}, io.Discard); err != nil || len(c.Small) != 0 {
		t.Errorf("-small \"\": %v, %v", c.Small, err)
	}
}

func TestHistogram(t *testing.T) {
	var h histogram
	for i := 1; i <= 1000; i++ {
		h.add(time.Duration(i) * time.Microsecond)
	}
	s := h.summary()
	if s.N != 1000 || s.Max != time.Millisecond {
		t.Fatalf("%+v", s)
	}
	// Quantiles are bucket upper bounds: never below, at most 1/32 above.
	for _, q := range []struct {
		got, want time.Duration
	}{{s.P50, 500 * time.Microsecond}, {s.P99, 990 * time.Microsecond}} {
		if q.got < q.want || q.got > q.want+q.want/32 {
			t.Errorf("quantile %v, want %v", q.got, q.want)
		}
	}
	// Past the range, quantiles are the maximum observed, never below.
	for _, big := range []time.Duration{1 << 42, 1<<42 + 1, 1 << 50} {
		var h histogram
		h.add(time.Millisecond)
		for range 99 {
			h.add(big)
		}
		if s := h.summary(); s.P50 < big || s.P99 < big || s.Max != big {
			t.Errorf("%d: %+v", big, s)
		}
	}
	for _, d := range []time.Duration{0, 1, 31, 32, 63, 64, 1 << 20, 1<<42 - 1} {
		if i := bucketOf(d); upperOf(i) < d || i >= nBuckets {
			t.Errorf("%d: bucket %d, upper %d", d, i, upperOf(i))
		}
	}
}
