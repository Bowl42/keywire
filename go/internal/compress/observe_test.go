package compress

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestQueueWaitObservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sink := newGateSink(false)
		q := busy(NewQueue(NewWriter(sink, nil), sink.closeWrite))
		defer q.Close()
		var starts, ends int
		var waited time.Duration
		q.ObserveWait = func(begin bool, d time.Duration) {
			if begin {
				starts++
			} else {
				ends++
				waited += d
			}
		}
		if _, err := q.Write(make([]byte, MaxBlock)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if _, err := q.Write(make([]byte, 2*MaxBlock)); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { _, err := q.Write([]byte{1}); done <- err }()
		synctest.Wait()
		if starts != 1 || ends != 0 {
			t.Fatal(starts, ends)
		}
		time.Sleep(20 * time.Millisecond)
		sink.setOpen(true)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if starts != 1 || ends != 1 || waited != 20*time.Millisecond {
			t.Fatal(starts, ends, waited)
		}
	})
}
