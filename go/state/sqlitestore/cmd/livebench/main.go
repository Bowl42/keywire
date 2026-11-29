// Command livebench measures a State's live path on the SQLite store: runs
// that each rewrite one growing live row on a schedule and finish with a
// persistent terminal row, small persistent writes beside them, local
// watchers, and optionally clients that follow the live collections over
// keywire connections and reconnect from time to time. See README.md for
// the scenarios, the measured results, and what keywire promises from them.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"time"
)

// config is one scenario. Every field is a flag with a default; check
// refuses values outside its bound.
type config struct {
	Duration  time.Duration   // load is planned for this long
	Runs      int             // concurrent runs, each with its own live collection
	Tick      time.Duration   // each run's update interval
	CapKiB    int             // a run's live row grows to this size
	GrowKiB   int             // and by this much per tick
	Hold      int             // ticks a run keeps rewriting at the cap before its terminal write
	Slow      time.Duration   // the slow local watcher's pause after each batch
	Small     []time.Duration // one small persistent writer per interval
	SmallSize int             // bytes of each small write
	Clients   int             // network clients, each following every run's live collection
	Reconnect time.Duration   // each client reconnects this often (0: never)
	Pool      int             // SQLite connection pool size
	FullFsync bool            // PRAGMA fullfsync and checkpoint_fullfsync (darwin only)
	Dir       string          // directory for the database (a new temporary one if empty)
	Drain     time.Duration   // after the load, how long subscribers have to take the last versions

	// delay, if set (by tests), is how long the fast local watchers and
	// the clients wait before taking each batch, so that the last
	// deliveries come after the load has ended.
	delay time.Duration
	// failAtEnd, in tests, makes every client fail as the load ends.
	failAtEnd bool
}

// header is the bytes each live row starts with: the run's tick number
// and the tick's planned time, as nanoseconds since the load began.
const header = 16

// maxCapKiB keeps a live row, header included, within the default state
// MaxValue (512 KiB).
const maxCapKiB = 511

func defaults() config {
	return config{
		Duration: 60 * time.Second, Runs: 8, Tick: 50 * time.Millisecond, CapKiB: 256, GrowKiB: 4,
		Slow: 500 * time.Millisecond, Small: []time.Duration{100 * time.Millisecond, 200 * time.Millisecond},
		SmallSize: 1024, Pool: 4, Drain: 10 * time.Second,
	}
}

func (c config) check() error {
	between := func(name string, v, lo, hi time.Duration) error {
		if v < lo || v > hi {
			return fmt.Errorf("-%s must be %v to %v", name, lo, hi)
		}
		return nil
	}
	ints := func(name string, v, lo, hi int) error {
		if v < lo || v > hi {
			return fmt.Errorf("-%s must be %d to %d", name, lo, hi)
		}
		return nil
	}
	errs := []error{
		between("duration", c.Duration, time.Second, 24*time.Hour),
		ints("runs", c.Runs, 1, 48),
		between("tick", c.Tick, time.Millisecond, 10*time.Second),
		ints("cap", c.CapKiB, 1, maxCapKiB),
		ints("grow", c.GrowKiB, 1, c.CapKiB),
		ints("hold", c.Hold, 0, 1_000_000),
		between("slow", c.Slow, time.Millisecond, time.Minute),
		ints("small-size", c.SmallSize, 1, 64<<10),
		ints("clients", c.Clients, 0, 64),
		ints("pool", c.Pool, 2, 64),
		between("drain", c.Drain, 100*time.Millisecond, 10*time.Minute),
	}
	if len(c.Small) > maxSmall {
		errs = append(errs, fmt.Errorf("-small takes at most %d intervals", maxSmall))
	}
	for _, d := range c.Small {
		errs = append(errs, between("small (each interval)", d, time.Millisecond, time.Minute))
	}
	if c.Reconnect != 0 {
		errs = append(errs, between("reconnect (0 for never)", c.Reconnect, 100*time.Millisecond, time.Hour))
	}
	if c.FullFsync && runtime.GOOS != "darwin" {
		errs = append(errs, errors.New("-fullfsync applies on darwin only"))
	}
	return errors.Join(errs...)
}

// maxSmall bounds the small writers.
const maxSmall = 8

// parseIntervals reads a comma-separated list of at most maxSmall
// durations, counted before anything is split; "" is none.
func parseIntervals(s string) ([]time.Duration, error) {
	if s == "" {
		return nil, nil
	}
	if strings.Count(s, ",") >= maxSmall {
		return nil, fmt.Errorf("-small takes at most %d intervals", maxSmall)
	}
	var out []time.Duration
	for _, f := range strings.Split(s, ",") {
		d, err := time.ParseDuration(f)
		if err != nil {
			return nil, fmt.Errorf("-small: %w", err)
		}
		out = append(out, d)
	}
	return out, nil
}

func parse(args []string, stderr io.Writer) (config, error) {
	c := defaults()
	fs := flag.NewFlagSet("livebench", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.DurationVar(&c.Duration, "duration", c.Duration, "how long load is planned for")
	fs.IntVar(&c.Runs, "runs", c.Runs, "concurrent runs, each with its own live collection")
	fs.DurationVar(&c.Tick, "tick", c.Tick, "each run's update interval")
	fs.IntVar(&c.CapKiB, "cap", c.CapKiB, "KiB a run's live row grows to before its terminal write")
	fs.IntVar(&c.GrowKiB, "grow", c.GrowKiB, "KiB a run's live row grows by per tick")
	fs.IntVar(&c.Hold, "hold", c.Hold, "ticks a run keeps rewriting its row at the cap before the terminal write")
	fs.DurationVar(&c.Slow, "slow", c.Slow, "pause of the slow local watcher after each batch")
	small := fs.String("small", "100ms,200ms", "intervals of the small persistent writers, comma-separated (empty for none)")
	fs.IntVar(&c.SmallSize, "small-size", c.SmallSize, "bytes of each small write")
	fs.IntVar(&c.Clients, "clients", c.Clients, "network clients following every live collection over a keywire connection")
	fs.DurationVar(&c.Reconnect, "reconnect", c.Reconnect, "how often each client drops its connection and resumes from its cursors (0: never)")
	fs.IntVar(&c.Pool, "pool", c.Pool, "SQLite connection pool size")
	fs.BoolVar(&c.FullFsync, "fullfsync", c.FullFsync, "set PRAGMA fullfsync and checkpoint_fullfsync (darwin)")
	fs.DurationVar(&c.Drain, "drain", c.Drain, "after the load, how long watchers and clients have to take the last versions")
	fs.StringVar(&c.Dir, "dir", c.Dir, "existing directory for the database file (a temporary directory if empty)")
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	if fs.NArg() > 0 {
		return c, fmt.Errorf("unexpected arguments: %q", fs.Args())
	}
	var err error
	if c.Small, err = parseIntervals(*small); err != nil {
		return c, err
	}
	return c, c.check()
}

func main() {
	c, err := parse(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(0)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "livebench:", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	r, err := run(ctx, c)
	if err != nil {
		fmt.Fprintln(os.Stderr, "livebench:", err)
		os.Exit(1)
	}
	if err := r.print(os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "livebench:", err)
		os.Exit(1)
	}
}
