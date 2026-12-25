package mux

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/openvandra/keywire/go/observe"
	"github.com/openvandra/keywire/go/observe/observetest"
)

func eventAttr(e observe.Event, key string) observe.Value {
	for _, a := range e.Attrs {
		if a.Key == key {
			return a.Value
		}
	}
	return observe.Value{}
}
func TestObservedStreamLifecycle(t *testing.T) {
	for _, how := range []string{"closed", "reset_local", "reset_remote", "conn_ended"} {
		t.Run(how, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := new(observetest.Recorder)
				cfg := testConfig
				cfg.Observer = r
				cfg.ConnID = "42"
				cfg.Peer = "peer"
				cfg.ServiceTimeout = time.Second
				remote := testConfig
				remote.ServiceTimeout = time.Second
				a, b := sessionsWith(t, cfg, remote)
				st, err := a.OpenServiceStream(context.Background(), 0)
				if err != nil {
					t.Fatal(err)
				}
				peer, err := b.AcceptStream(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				_, _ = st.Write([]byte{1, 2, 3})
				synctest.Wait()
				switch how {
				case "closed":
					_ = st.Close()
					_ = peer.Close()
				case "reset_local":
					st.Reset(123)
				case "reset_remote":
					peer.Reset(1)
				case "conn_ended":
					a.Close()
				}
				synctest.Wait()
				a.Close()
				b.Close()
				synctest.Wait()
				if len(r.Events("keywire.stream.begin")) != 1 || len(r.Events("keywire.stream.end")) != 1 {
					t.Fatal(r.Events(""))
				}
				e := r.Events("keywire.stream.end")[0]
				if got := eventAttr(e, "how").AsString(); got != how {
					t.Fatalf("how %s want %s", got, how)
				}
				if eventAttr(e, "stream").AsString() != "42/1" || eventAttr(e, "service").AsString() != "0" {
					t.Fatal(e)
				}
				if eventAttr(e, "bytes_out").AsInt() != 4 {
					t.Fatal(e)
				}
				if p := r.Problems(false); len(p) != 0 {
					t.Fatal(p)
				}
			})
		})
	}
}
func TestObservedInboundServiceAndLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := new(observetest.Recorder)
		cfg := testConfig
		cfg.Observer = r
		cfg.ConnID = "43"
		cfg.ServiceTimeout = time.Second
		cfg.MaxStreams = 1
		a, b := sessionsWith(t, testConfig, cfg)
		st, err := a.OpenServiceStream(context.Background(), 0)
		if err != nil {
			t.Fatal(err)
		}
		peer, err := b.AcceptStream(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.OpenStream(context.Background()); err != ErrTooManyStreams {
			t.Fatal(err)
		}
		if eventAttr(r.Events("keywire.stream.begin")[0], "service").AsString() != "unknown" {
			t.Fatal("service known too soon")
		}
		if eventAttr(r.Events("keywire.stream.service")[0], "service").AsString() != "0" {
			t.Fatal("missing service")
		}
		if len(r.Events("keywire.limit")) != 1 {
			t.Fatal("missing limit")
		}
		st.Reset(0)
		synctest.Wait()
		peer.Reset(0)
		b.Close()
		a.Close()
		synctest.Wait()
		if len(r.Events("keywire.stream.end")) != 1 {
			t.Fatal("unbalanced")
		}
		if p := r.Problems(false); len(p) != 0 {
			t.Fatal(p)
		}
	})
}
func TestObservedCreditWaitAndRemoval(t *testing.T) {
	for _, remove := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			r := new(observetest.Recorder)
			cfg := testConfig
			cfg.Observer = r
			cfg.ConnID = "44"
			a, b := sessionsWith(t, cfg, testConfig)
			st, _ := a.OpenStream(context.Background())
			synctest.Wait()
			a.mu.Lock()
			st.sendWindow = 0
			a.mu.Unlock()
			done := make(chan struct{})
			go func() { defer close(done); _, _ = st.Write([]byte{1}) }()
			synctest.Wait()
			time.Sleep(20 * time.Millisecond)
			if remove {
				st.Reset(1)
			} else {
				a.mu.Lock()
				st.sendWindow = 1
				st.cond.Broadcast()
				a.mu.Unlock()
			}
			<-done
			if !remove {
				st.Reset(0)
			}
			synctest.Wait()
			a.Close()
			b.Close()
			synctest.Wait()
			e := r.Events("keywire.stream.end")[0]
			if eventAttr(e, "waiting").AsBool() != remove {
				t.Fatal(e)
			}
			if remove {
				if len(r.Events("keywire.stream.wait")) != 0 || eventAttr(e, "wait_credit").AsDuration() != 0 {
					t.Fatal("removal wait counted")
				}
			} else {
				if len(r.Events("keywire.stream.wait")) != 1 || eventAttr(e, "wait_credit").AsDuration() != 20*time.Millisecond {
					t.Fatal(e)
				}
			}
			if p := r.Problems(false); len(p) != 0 {
				t.Fatal(p)
			}
		})
	}
}
func TestNilStreamObservationAllocations(t *testing.T) {
	// Exercise exactly the guarded reporting path, with and without an Observer.
	s := &Session{}
	st := newStream(s, 1)
	nilAllocs := testing.AllocsPerRun(100, func() {
		if s.cfg.Observer != nil {
			st.beginObserved("local")
			st.endObserved("closed")
		}
	})
	if nilAllocs != 0 {
		t.Fatalf("nil observer allocated %g", nilAllocs)
	}
	s.cfg.Observer = new(observetest.Recorder)
	observed := testing.AllocsPerRun(100, func() {
		if s.cfg.Observer != nil {
			st.beginObserved("local")
			st.endObserved("closed")
		}
	})
	if observed <= nilAllocs {
		t.Fatal("observed reporting not exercised")
	}
}

func TestObservedQueueWaitTotals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := new(observetest.Recorder)
		cfg := testConfig
		cfg.Observer = r
		cfg.ConnID = "45"
		a, b := sessionsWith(t, cfg, testConfig)
		st, _ := a.OpenStream(context.Background())
		synctest.Wait()
		st.QueueWait(true, 0)
		time.Sleep(11 * time.Millisecond)
		st.QueueWait(false, 11*time.Millisecond)
		st.QueueWait(true, 0)
		st.Reset(0)
		st.QueueWait(false, 20*time.Millisecond)
		a.Close()
		b.Close()
		synctest.Wait()
		e := r.Events("keywire.stream.end")[0]
		if !eventAttr(e, "waiting").AsBool() || eventAttr(e, "wait_queue").AsDuration() != 11*time.Millisecond || len(r.Events("keywire.stream.wait")) != 1 {
			t.Fatal(e)
		}
		if p := r.Problems(false); len(p) != 0 {
			t.Fatal(p)
		}
	})
}
