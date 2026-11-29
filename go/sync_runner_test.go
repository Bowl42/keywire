package keywire

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestSyncRunnerFoldsAsks(t *testing.T) {
	var r syncRunner
	r.ask() // before start: runs once start comes
	var runs atomic.Int32
	release := make(chan struct{})
	ran := make(chan struct{}, 10)
	r.start(func() {
		runs.Add(1)
		ran <- struct{}{}
		<-release
	}, func() bool { return false }, time.Hour, false)
	<-ran
	for range 5 {
		r.ask() // while running: fold into one more run
	}
	release <- struct{}{}
	<-ran
	close(release)
	time.Sleep(20 * time.Millisecond)
	if n := runs.Load(); n != 2 {
		t.Fatalf("ran %d times, want 2", n)
	}
	r.stop()
	r.ask()
	time.Sleep(20 * time.Millisecond)
	if n := runs.Load(); n != 2 {
		t.Fatalf("ran %d times after stop, want 2", n)
	}
}

func TestSyncRunnerTicksWhileDue(t *testing.T) {
	for _, due := range []bool{true, false} {
		var r syncRunner
		ran := make(chan struct{}, 1)
		r.start(func() {
			select {
			case ran <- struct{}{}:
			default:
			}
		}, func() bool { return due }, 5*time.Millisecond, false)
		select {
		case <-ran:
			if !due {
				t.Fatal("ran while not due")
			}
		case <-time.After(100 * time.Millisecond):
			if due {
				t.Fatal("did not run on a due tick")
			}
		}
		r.stop()
	}
}
