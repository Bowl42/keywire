package state

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/openvandra/keywire/go/internal/stateshared"
	"github.com/openvandra/keywire/go/internal/statewire"
)

// Limits bound a State, and what a Client takes. A zero field takes its
// default (DefaultLimits); a value outside its bound is refused
// (spec/state.md, section 7).
type Limits struct {
	MaxName, MaxValue, MaxPayload                   int
	PageEntries, PageBytes                          int
	MaxQueryArgs, MaxQueryResult, MaxChannelMessage int
	// ChunkSize cuts blobs into chunks, each hashed and verified on its
	// own: a power of two from 64 KiB to 16 MiB, alike on every device
	// (spec/state.md, section 2.9). MaxBlob bounds one blob, at most
	// MaxBlobChunks chunks.
	ChunkSize                              int
	MaxBlob                                uint64
	Querying, Reading, Writing, Commanding int
	// UnlockedCommanding bounds the commands registered with
	// HandleUnlocked in flight at once, Commanding the others.
	UnlockedCommanding                            int
	ChannelsPerConn, SyncsPerConn, MaxCollections int
	TxRows, TxBytes                               int
	LiveRows, LiveBytes                           int
	MaxOutcomes                                   int
	OutcomeAge                                    time.Duration
	// MaxCommandResult bounds what a command's handler may set
	// (Call.SetResult): at most 16 MiB, and at most the frame bound the
	// other limits derive with no shared collection less 128, so a result
	// and its read-back fit a frame. A zero takes 512 KiB, or that bound
	// if less (spec/state.md, section 7).
	MaxCommandResult int
	// MaxOutcomeBytes bounds the bytes of the results the recorded
	// outcomes hold together, with a store that keeps results
	// (ResultStore): at least MaxCommandResult.
	MaxOutcomeBytes int
	// Authorizing bounds Authorize calls running at once, AuthorizeQueue
	// the checks waiting for one (spec/state.md, section 6).
	Authorizing, AuthorizeQueue int
}

const (
	kib = 1 << 10
	mib = 1 << 20
	gib = 1 << 30
	day = 24 * time.Hour
)

// DefaultLimits are the limits a zero field takes.
func DefaultLimits() Limits {
	return Limits{
		MaxName: 256, MaxValue: 512 * kib, MaxPayload: 512 * kib,
		PageEntries: 1024, PageBytes: 256 * kib,
		MaxQueryArgs: 64 * kib, MaxQueryResult: 512 * kib, MaxChannelMessage: 512 * kib,
		ChunkSize: mib, MaxBlob: 4 * gib,
		Querying: 8, Reading: 16, Writing: 4, Commanding: 64, UnlockedCommanding: 16,
		ChannelsPerConn: 16, SyncsPerConn: 2, MaxCollections: 64,
		TxRows: 4096, TxBytes: 64 * mib,
		LiveRows: 100000, LiveBytes: 256 * mib,
		MaxOutcomes:      100000,
		OutcomeAge:       7 * day,
		MaxCommandResult: 512 * kib, MaxOutcomeBytes: 64 * mib,
		Authorizing: 8, AuthorizeQueue: 256,
	}
}

const (
	// commandResultRoom is what a frame holds beside a command's result:
	// an OutcomeResult's epoch, digest and framing take under 100 bytes
	// (spec/state.md, 5.4).
	commandResultRoom = 128
)

type intBound struct {
	name  string
	v     *int
	d, lo int
	hi    int64
}

// WithDefaults are l with every zero field at its default, or an error if
// a field is outside its bound.
func (l Limits) WithDefaults() (Limits, error) {
	d := DefaultLimits()
	for _, b := range []intBound{
		{"MaxName", &l.MaxName, d.MaxName, 1, math.MaxUint16},
		{"MaxValue", &l.MaxValue, d.MaxValue, 1, 16 * mib},
		{"MaxPayload", &l.MaxPayload, d.MaxPayload, 1, 16 * mib},
		{"PageEntries", &l.PageEntries, d.PageEntries, 1, 65536},
		{"PageBytes", &l.PageBytes, d.PageBytes, kib, 16 * mib},
		{"MaxQueryArgs", &l.MaxQueryArgs, d.MaxQueryArgs, 1, 16 * mib},
		{"MaxQueryResult", &l.MaxQueryResult, d.MaxQueryResult, 1, 16 * mib},
		{"MaxChannelMessage", &l.MaxChannelMessage, d.MaxChannelMessage, 1, 16 * mib},
		{"Querying", &l.Querying, d.Querying, 1, 1024},
		{"Reading", &l.Reading, d.Reading, 1, 1024},
		{"Writing", &l.Writing, d.Writing, 1, 1024},
		{"ChunkSize", &l.ChunkSize, d.ChunkSize, MinChunkSize, MaxChunkSize},
		{"Commanding", &l.Commanding, d.Commanding, 1, 4096},
		{"UnlockedCommanding", &l.UnlockedCommanding, d.UnlockedCommanding, 1, 4096},
		{"ChannelsPerConn", &l.ChannelsPerConn, d.ChannelsPerConn, 1, 4096},
		{"SyncsPerConn", &l.SyncsPerConn, d.SyncsPerConn, 1, 16},
		{"MaxCollections", &l.MaxCollections, d.MaxCollections, 1, 1024},
		{"TxRows", &l.TxRows, d.TxRows, 1, 1 << 20},
		{"TxBytes", &l.TxBytes, d.TxBytes, kib, gib},
		{"LiveRows", &l.LiveRows, d.LiveRows, 1, math.MaxUint32},
		{"LiveBytes", &l.LiveBytes, d.LiveBytes, kib, 1 << 40},
		{"MaxOutcomes", &l.MaxOutcomes, d.MaxOutcomes, 1, math.MaxUint32},
		{"Authorizing", &l.Authorizing, d.Authorizing, 1, 1024},
		{"AuthorizeQueue", &l.AuthorizeQueue, d.AuthorizeQueue, 1, 65536},
	} {
		if err := b.check(); err != nil {
			return Limits{}, err
		}
	}
	if l.ChunkSize&(l.ChunkSize-1) != 0 {
		return Limits{}, errors.New("keywire: state Limits.ChunkSize must be a power of two")
	}
	if l.MaxBlob == 0 {
		l.MaxBlob = min(d.MaxBlob, MaxBlobChunks*uint64(l.ChunkSize))
	}
	if most := MaxBlobChunks * uint64(l.ChunkSize); l.MaxBlob > most {
		return Limits{}, fmt.Errorf("keywire: state Limits.MaxBlob must be 1 to %d (MaxBlobChunks × ChunkSize)", most)
	}
	if err := duration("OutcomeAge", &l.OutcomeAge, d.OutcomeAge, time.Hour, 365*day); err != nil {
		return Limits{}, err
	}
	frame, err := frameBound(l, nil)
	if err != nil {
		return Limits{}, err
	}
	most := frame - commandResultRoom
	for _, b := range []intBound{
		{"MaxCommandResult", &l.MaxCommandResult, min(d.MaxCommandResult, most), 1, int64(min(most, 16*mib))},
		{"MaxOutcomeBytes", &l.MaxOutcomeBytes, d.MaxOutcomeBytes, max(l.MaxCommandResult, kib), 1 << 40},
	} {
		if err := b.check(); err != nil {
			return Limits{}, err
		}
	}
	return l, nil
}

func (b intBound) check() error {
	if *b.v == 0 {
		*b.v = b.d
	}
	if *b.v < b.lo || int64(*b.v) > b.hi {
		return fmt.Errorf("keywire: state %s must be %d to %d", b.name, b.lo, b.hi)
	}
	return nil
}

func duration(name string, v *time.Duration, d, lo, hi time.Duration) error {
	if *v == 0 {
		*v = d
	}
	if *v < lo || *v > hi {
		return fmt.Errorf("keywire: state %s must be %v to %v", name, lo, hi)
	}
	return nil
}

// SharedLimits bound one shared collection. A zero field takes its
// default (DefaultSharedLimits).
type SharedLimits struct {
	MaxID, MaxValue, MaxEntries, MaxBytes int
	Retention, MaxSkew                    time.Duration
}

// DefaultSharedLimits are the limits a zero field takes.
func DefaultSharedLimits() SharedLimits {
	return SharedLimits{MaxID: 128, MaxValue: 16 * kib, MaxEntries: 1024, MaxBytes: mib, Retention: 30 * day, MaxSkew: time.Hour}
}

// withDefaults are s with every zero field at its default, checked against
// the State's limits l.
func (s SharedLimits) withDefaults(l Limits) (SharedLimits, error) {
	d := DefaultSharedLimits()
	for _, b := range []intBound{
		{"Shared.MaxID", &s.MaxID, min(d.MaxID, l.MaxName), 1, int64(l.MaxName)},
		{"Shared.MaxValue", &s.MaxValue, min(d.MaxValue, l.MaxValue), 1, int64(l.MaxValue)},
		{"Shared.MaxEntries", &s.MaxEntries, d.MaxEntries, 1, 1 << 20},
	} {
		if err := b.check(); err != nil {
			return SharedLimits{}, err
		}
	}
	if err := (intBound{"Shared.MaxBytes", &s.MaxBytes, max(d.MaxBytes, s.MaxValue), s.MaxValue, gib}).check(); err != nil {
		return SharedLimits{}, err
	}
	if err := duration("Shared.Retention", &s.Retention, d.Retention, time.Millisecond, 3653*day); err != nil {
		return SharedLimits{}, err
	}
	if err := duration("Shared.MaxSkew", &s.MaxSkew, min(d.MaxSkew, s.Retention), time.Millisecond, s.Retention); err != nil {
		return SharedLimits{}, err
	}
	if s.Retention%time.Millisecond != 0 || s.MaxSkew%time.Millisecond != 0 {
		return SharedLimits{}, errors.New("keywire: state shared Retention and MaxSkew are whole milliseconds")
	}
	return s, nil
}

func (s SharedLimits) index() stateshared.Limits {
	return stateshared.Limits{MaxID: s.MaxID, MaxValue: s.MaxValue, MaxEntries: s.MaxEntries, MaxBytes: s.MaxBytes, Retention: s.Retention, MaxSkew: s.MaxSkew}
}

// maxFrame bounds every frame: a 4-byte length carries more, but both
// runtimes index buffers with 31 bits.
const maxFrame = math.MaxInt32

// FrameBound is the largest message a State under l with collections c
// sends or takes (spec/state.md, section 5.4).
func FrameBound(l Limits, c []Collection) (int, error) {
	l, err := l.WithDefaults()
	if err != nil {
		return 0, err
	}
	var shared []SharedLimits
	for _, col := range c {
		if col.Mode == Shared {
			s, err := col.Shared.withDefaults(l)
			if err != nil {
				return 0, err
			}
			shared = append(shared, s)
		}
	}
	return frameBound(l, shared)
}

// checked is 64-bit arithmetic that reports overflow once, at the end.
type checked struct{ over bool }

func (c *checked) add(xs ...uint64) uint64 {
	var s uint64
	for _, x := range xs {
		if s+x < s {
			c.over = true
		}
		s += x
	}
	return s
}

func (c *checked) mul(a, b uint64) uint64 {
	if a != 0 && b > math.MaxUint64/a {
		c.over = true
	}
	return a * b
}

func frameBound(l Limits, shared []SharedLimits) (int, error) {
	var c checked
	v := statewire.Varint
	f := func(n uint64) uint64 { return c.add(2, v(n), n) }
	const u = 12
	env := func(n uint64) uint64 { return c.add(u, f(n)) }
	name := f(uint64(l.MaxName))
	maxName, maxValue := uint64(l.MaxName), uint64(l.MaxValue)
	pageEntries, pageBytes := uint64(l.PageEntries), uint64(l.PageBytes)

	ro := c.add(2*u, c.mul(3, c.add(2, v(c.add(maxName, maxValue, 64)))))
	rows := env(c.add(4*u, f(c.add(f(16), u)), c.mul(pageEntries, ro), max(pageBytes, c.add(maxName, maxValue))))
	logs := env(c.add(2*u, f(16), c.mul(pageEntries, c.add(2, v(maxValue))), max(pageBytes, maxValue)))
	// A feed batch: its entries' overhead is under a row's, so it never
	// raises the bound past rows (spec/state.md, 5.4).
	fe := c.add(2*u, c.mul(2, c.add(2, v(c.add(maxValue, 2*u+12)))))
	feeds := env(c.add(4*u, f(16), c.mul(pageEntries, fe), max(pageBytes, maxValue)))
	request := env(c.add(64, name, f(max(uint64(l.MaxPayload), uint64(l.MaxQueryArgs))), statewire.MaxTrailer))
	answer := env(c.add(u, f(max(uint64(l.MaxQueryResult), uint64(l.MaxChannelMessage), pageBytes))))
	var sync uint64
	for _, s := range shared {
		entry := c.add(f(uint64(s.MaxID)), f(uint64(s.MaxValue)), 3*u, f(32))
		sync = max(sync, env(max(65536, c.add(name, f(entry)))))
	}
	summary := env(c.mul(uint64(l.MaxCollections), f(c.add(name, c.mul(16, f(32))))))
	bound := max(65536, rows, logs, feeds, request, answer, sync, summary)
	if c.over || bound > maxFrame {
		return 0, errors.New("keywire: the state limits derive a frame bound past 2^31-1 bytes")
	}
	return int(bound), nil
}
