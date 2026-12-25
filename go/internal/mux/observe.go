package mux

import (
	"context"
	"strconv"
	"time"

	"github.com/openvandra/keywire/go/observe"
)

type streamObservation struct {
	id, side      string
	since         time.Time
	credit, queue time.Duration
	waiting       int
	ended         bool
}

func (st *Stream) serviceObserved() string {
	if !st.gotService {
		return "unknown"
	}
	return strconv.Itoa(int(st.service))
}
func (st *Stream) beginObserved(side string) {
	st.observed = &streamObservation{id: st.s.cfg.ConnID + "/" + strconv.FormatUint(st.id, 10), side: side, since: time.Now()}
	st.eventObserved("keywire.stream.begin", []observe.Attr{observe.S("peer", st.s.cfg.Peer)})
}
func (st *Stream) eventObserved(name string, extra []observe.Attr) {
	o := st.observed
	attrs := []observe.Attr{observe.S("stream", o.id), observe.MS("side", o.side), observe.MS("service", st.serviceObserved())}
	st.s.cfg.Observer.Event(context.Background(), observe.Event{Name: name, Attrs: append(attrs, extra...)})
}
func (st *Stream) endObserved(how string) {
	o := st.observed
	if o == nil || o.ended {
		return
	}
	o.ended = true
	code := uint64(0)
	resetClass := "0"
	if how == "" {
		how = "closed"
		if e, ok := st.err.(*ResetError); ok {
			code = e.Code
			how = "reset_local"
			if e.Remote {
				how = "reset_remote"
			}
		}
	}
	if code == 1 {
		resetClass = "1"
	} else if code > 1 {
		resetClass = "other"
	}
	st.eventObserved("keywire.stream.end", []observe.Attr{observe.MS("how", how), observe.I("reset_code", int64(code)), observe.MS("reset_class", resetClass), observe.D("lifetime", time.Since(o.since)), observe.I("bytes_in", st.bytesIn), observe.I("bytes_out", st.bytesOut), observe.D("wait_credit", o.credit), observe.D("wait_queue", o.queue), observe.B("waiting", o.waiting > 0)})
}
func (st *Stream) beginCreditObserved(start *time.Time) {
	if start.IsZero() {
		*start = time.Now()
		st.observed.waiting++
	}
}
func (st *Stream) finishCreditObserved(start *time.Time) {
	if start.IsZero() {
		return
	}
	st.observed.waiting--
	if !st.observed.ended {
		st.waitObserved("credit", time.Since(*start))
	}
	*start = time.Time{}
}
func (st *Stream) waitObserved(kind string, d time.Duration) {
	if kind == "credit" {
		st.observed.credit += d
	} else {
		st.observed.queue += d
	}
	if d > 10*time.Millisecond {
		st.s.cfg.Observer.Event(context.Background(), observe.Event{Name: "keywire.stream.wait", Attrs: []observe.Attr{observe.S("stream", st.observed.id), observe.MS("service", st.serviceObserved()), observe.MS("for", kind), observe.D("waited", d)}})
	}
}

// QueueWait records a compressed writer's wait. It is installed only when observed.
func (st *Stream) QueueWait(begin bool, elapsed time.Duration) {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	o := st.observed
	if begin {
		o.waiting++
		return
	}
	o.waiting--
	if !o.ended {
		st.waitObserved("queue", elapsed)
	}
}
func (s *Session) limitObserved(limit string) {
	s.cfg.Observer.Event(context.Background(), observe.Event{Name: "keywire.limit", Attrs: []observe.Attr{observe.MS("limit", limit), observe.S("peer", s.cfg.Peer)}})
}
