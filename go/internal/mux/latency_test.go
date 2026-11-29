package mux

import (
	"context"
	"io"
	"testing"
	"time"
)

// delayed delivers each record after a fixed one-way delay, like a long path.
type delayed struct {
	*pipe
	delay time.Duration
}

func (d *delayed) WriteRecord(ctx context.Context, b []byte) error {
	b = append(append([]byte(nil), b...), encodeTime(time.Now().Add(d.delay))...)
	select {
	case d.out <- b:
		return nil
	case <-d.closed:
		return io.ErrClosedPipe
	case <-ctx.Done():
		return ctx.Err()
	}
}

func encodeTime(t time.Time) []byte {
	n := t.UnixNano()
	out := make([]byte, 8)
	for i := range out {
		out[i] = byte(n >> (8 * i))
	}
	return out
}

func decodeTime(b []byte) time.Time {
	var n int64
	for i := range 8 {
		n |= int64(b[i]) << (8 * i)
	}
	return time.Unix(0, n)
}

func (d *delayed) ReadRecord(ctx context.Context) ([]byte, error) {
	b, err := d.pipe.ReadRecord(ctx)
	if err != nil {
		return nil, err
	}
	at := decodeTime(b[len(b)-8:])
	time.Sleep(time.Until(at))
	return b[:len(b)-8], nil
}

// BenchmarkLongPath measures one stream over a 100 ms round trip; the
// windows, not the link, bound it.
func BenchmarkLongPath(b *testing.B) {
	for _, w := range []struct {
		name         string
		stream, conn uint64
	}{{"initial", 0, 0}, {"widest", MaxStreamWindow, MaxConnWindow}} {
		b.Run(w.name, func(b *testing.B) {
			pa, pb := newPipePair(1024)
			cfg := Config{MaxStreams: 8, AcceptBacklog: 4, KeepAlive: time.Hour, Timeout: time.Hour, StreamWindow: w.stream, ConnWindow: w.conn}
			da := cfg
			da.Dialer = true
			sa := New(&delayed{pa, 50 * time.Millisecond}, da)
			sb := New(&delayed{pb, 50 * time.Millisecond}, cfg)
			defer sa.Close()
			defer sb.Close()

			st, _ := sa.OpenStream(context.Background())
			go func() {
				p, err := sb.AcceptStream(context.Background())
				if err == nil {
					_, _ = io.Copy(io.Discard, p)
				}
			}()
			buf := make([]byte, 8<<20)
			b.SetBytes(int64(len(buf)))
			for b.Loop() {
				if _, err := st.Write(buf); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
