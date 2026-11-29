package main

import (
	"fmt"
	"math"
	"math/bits"
	"sync"
	"time"
)

// A histogram counts durations in fixed buckets, so a run of any length
// holds the same memory: 32 buckets per power of two from 32 ns to
// 2^42 ns (about 73 minutes), each at most 1/32 (about 3%) wide relative
// to its lower bound. Quantiles are reported as their bucket's upper
// bound, never below the true value; the maximum is kept exactly. The
// last bucket also takes every value past the range (overflow), so a
// quantile falling in it is reported as the maximum observed, which is
// at least every value the bucket holds.
const (
	subBits    = 5
	subBuckets = 1 << subBits
	maxExp     = 42 - subBits - 1
	nBuckets   = (maxExp + 2) * subBuckets
)

type histogram struct {
	mu     sync.Mutex
	counts [nBuckets]uint64
	n      uint64
	max    time.Duration
}

func bucketOf(d time.Duration) int {
	v := uint64(max(d, 0))
	if v < subBuckets {
		return int(v)
	}
	exp := bits.Len64(v) - subBits - 1
	if exp > maxExp {
		return nBuckets - 1
	}
	return (exp+1)*subBuckets + int(v>>uint(exp)) - subBuckets
}

// upperOf is the largest duration bucket i holds.
func upperOf(i int) time.Duration {
	if i < subBuckets {
		return time.Duration(i)
	}
	exp := i/subBuckets - 1
	sub := uint64(i%subBuckets + subBuckets)
	return time.Duration((sub+1)<<uint(exp) - 1)
}

func (h *histogram) add(d time.Duration) {
	h.mu.Lock()
	h.counts[bucketOf(d)]++
	h.n++
	h.max = max(h.max, d)
	h.mu.Unlock()
}

// summary is a histogram's count and quantiles.
type summary struct {
	N             uint64
	P50, P99, Max time.Duration
}

func (h *histogram) summary() summary {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.n == 0 {
		return summary{}
	}
	q := func(f float64) time.Duration {
		rank := max(uint64(math.Ceil(f*float64(h.n))), 1)
		var seen uint64
		for i, c := range h.counts {
			if seen += c; seen >= rank {
				if i == nBuckets-1 {
					return h.max
				}
				return min(upperOf(i), h.max)
			}
		}
		return h.max
	}
	return summary{N: h.n, P50: q(0.50), P99: q(0.99), Max: h.max}
}

func (s summary) String() string {
	if s.N == 0 {
		return "n=0"
	}
	r := func(d time.Duration) time.Duration { return d.Round(10 * time.Microsecond) }
	return fmt.Sprintf("n=%7d p50=%9v p99=%9v max=%9v", s.N, r(s.P50), r(s.P99), r(s.Max))
}
