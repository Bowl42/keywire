package discovery

import (
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

func newPublisher(t *testing.T, nd *node, opts PublisherOptions) *Publisher {
	t.Helper()
	p, err := NewPublisher(nd.net, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// A published listing reaches the relay, with its code and the name
// proof, and is withdrawn by an empty one.
func TestPublishListing(t *testing.T) {
	f := newFixture(t, Options{})
	a := newNode(t, f, "Synthetic A")
	if err := a.kit.Roster.Grant(a.kit.Identity.Signer(), keywire.Grant{Kind: keywire.GrantNetwork, Name: "Synthetic home"}); err != nil {
		t.Fatal(err)
	}
	p := newPublisher(t, a, PublisherOptions{})
	code, err := p.Publish(Listing{Nearby: true, ReachTTL: time.Minute, Info: []byte("i"), NameRecords: a.kit.Roster.NameProof(a.key(), MaxNameRecords)})
	if err != nil || !ValidReach(code) || p.Code() != code {
		t.Fatalf("code %q %v", code, err)
	}
	eventually(t, "the listing at the relay", func() bool { return f.holds(code) == "Synthetic A" })
	if c, n := f.reach(t, code); c != 200 || n.NetworkName != "Synthetic home" || n.Info != "aQ" {
		t.Fatalf("reach %d %+v", c, n)
	}
	if near := f.nearby(t); len(near) != 1 {
		t.Fatalf("nearby %+v", near)
	}
	if _, err := p.Publish(Listing{}); err != nil {
		t.Fatal(err)
	}
	if p.Code() != "" {
		t.Fatal("a code without ReachTTL")
	}
	eventually(t, "the listing withdrawn", func() bool { return f.listed() == 0 })
	for name, l := range map[string]Listing{
		"negative ttl": {ReachTTL: -time.Second},
		"long ttl":     {ReachTTL: MaxReachTTL + time.Millisecond},
		"partial ms":   {ReachTTL: time.Microsecond},
		"info 65":      {Info: make([]byte, MaxInfo+1)},
		"5 records":    {NameRecords: [][]byte{record(98), record(98), record(98), record(98), record(98)}},
		"small record": {NameRecords: [][]byte{record(10)}},
	} {
		if _, err := p.Publish(l); err == nil {
			t.Errorf("%s published", name)
		}
	}
}

// After BUSY the Publisher retries after a backoff, sending only its
// latest listing.
func TestPublishRecoversAfterBusy(t *testing.T) {
	f := newFixture(t, Options{})
	a := newNode(t, f, "Synthetic A")
	// Six listings use the session's minute.
	for i := range defaultLimits.ListingsPerMinute {
		if s := a.list(t, wireListing{info: []byte{byte(i)}}); s != StatusOK {
			t.Fatal(s)
		}
	}
	var sends atomic.Int32
	p, err := NewPublisher(a.net, PublisherOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	p.sent = func(keywire.RelayRegistration) { sends.Add(1) }
	_, _ = p.Publish(Listing{Info: []byte("first")})
	eventually(t, "a BUSY answer", func() bool { return slices.Contains(f.statuses(), StatusBusy) })
	_, _ = p.Publish(Listing{Nearby: true, Info: []byte("latest")})
	f.clock.add(time.Minute)
	eventually(t, "the latest listing taken", func() bool { return f.listed() == 1 })
	if near := f.nearby(t); len(near) != 1 || near[0].Info != "bGF0ZXN0" {
		t.Fatalf("nearby %+v", near)
	}
	if sends.Load() < 2 {
		t.Fatal("no retry")
	}
}

// Only a COLLISION draws a new code, told to OnCode, at most three times
// for one listing; then it is reported and sent no more.
func TestPublishCollisionRedraws(t *testing.T) {
	f := newFixture(t, Options{})
	a := newNode(t, f, "Synthetic A")
	b := newNode(t, f, "Synthetic B")
	if s := a.list(t, wireListing{reach: "ABCD2345", reachTTL: MaxReachTTL}); s != StatusOK {
		t.Fatal(s)
	}
	var mu sync.Mutex
	var codes []string
	var errs []error
	p, err := NewPublisher(b.net, PublisherOptions{
		OnCode:  func(c string) { mu.Lock(); codes = append(codes, c); mu.Unlock() },
		OnError: func(_ string, err error) { mu.Lock(); errs = append(errs, err); mu.Unlock() },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	draws := []string{"ABCD2345", "ABCD2345", "WXYZ2345"}
	var drawn atomic.Int32
	p.draw = func() string { return draws[min(int(drawn.Add(1))-1, len(draws)-1)] }
	code, _ := p.Publish(Listing{ReachTTL: time.Minute})
	if code != "ABCD2345" {
		t.Fatal(code)
	}
	eventually(t, "the redrawn code at the relay", func() bool { return f.holds("WXYZ2345") == "Synthetic B" })
	mu.Lock()
	if !slices.Equal(codes, []string{"ABCD2345", "WXYZ2345"}) || len(errs) != 0 || p.Code() != "WXYZ2345" {
		t.Fatalf("codes %v errs %v", codes, errs)
	}
	mu.Unlock()
	collisions := 0
	for _, s := range f.statuses() {
		if s == StatusCollision {
			collisions++
		}
	}
	if collisions != 2 {
		t.Fatalf("%d collisions", collisions)
	}
	// Always the taken code: three redraws, then ErrCollision.
	f.clock.add(time.Minute)
	p.draw = func() string { return "ABCD2345" }
	_, _ = p.Publish(Listing{ReachTTL: time.Minute, Info: []byte("again")})
	eventually(t, "ErrCollision", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(errs) == 1 && errors.Is(errs[0], ErrCollision)
	})
	before := len(f.statuses())
	time.Sleep(4 * defaultPublisher.Backoff)
	if len(f.statuses()) != before {
		t.Fatal("a listing given up was sent again")
	}
}

// A relay without discovery refuses the service: the Publisher stops for
// it for good. One that answers INVALID is given nothing more until the
// next Publish.
func TestPublishStopsForRefusals(t *testing.T) {
	plain, err := keywire.NewRelay(keywire.RelayConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = plain.Close() })
	f := newFixture(t, Options{})
	var h http.Handler = plain
	f.handler.Store(&h)
	a := newNode(t, f, "Synthetic A")
	var sends atomic.Int32
	p := newPublisher(t, a, PublisherOptions{})
	p.sent = func(keywire.RelayRegistration) { sends.Add(1) }
	_, _ = p.Publish(Listing{Nearby: true})
	eventually(t, "a send", func() bool { return sends.Load() == 1 })
	_, _ = p.Publish(Listing{Nearby: true, Info: []byte{1}})
	time.Sleep(4 * defaultPublisher.Backoff)
	if sends.Load() != 1 {
		t.Fatalf("%d sends to a relay without discovery", sends.Load())
	}

	g := newFixture(t, Options{})
	b := newNode(t, g, "Synthetic B")
	var invalid atomic.Int32
	q := newPublisher(t, b, PublisherOptions{OnError: func(_ string, err error) {
		if errors.Is(err, ErrInvalid) {
			invalid.Add(1)
		}
	}})
	var qsends atomic.Int32
	q.sent = func(keywire.RelayRegistration) { qsends.Add(1) }
	_, _ = q.Publish(Listing{NameRecords: [][]byte{record(200)}})
	eventually(t, "ErrInvalid", func() bool { return invalid.Load() == 1 })
	time.Sleep(4 * defaultPublisher.Backoff)
	if qsends.Load() != 1 {
		t.Fatalf("%d sends of an invalid listing", qsends.Load())
	}
	_, _ = q.Publish(Listing{Nearby: true})
	eventually(t, "the next listing", func() bool { return g.listed() == 1 })
}

// A Node registering again, at a relay started afresh, is given the
// listing again.
func TestPublishAcrossReconnects(t *testing.T) {
	f := newFixture(t, Options{Page: "https://pair.example/first"})
	a := newNode(t, f, "Synthetic A")
	p := newPublisher(t, a, PublisherOptions{})
	_, _ = p.Publish(Listing{Nearby: true})
	eventually(t, "the listing", func() bool { return f.listed() == 1 })
	eventually(t, "the first page", func() bool {
		return slices.Equal(p.Pages(), []RelayPage{{Relay: f.url, Page: "https://pair.example/first"}})
	})
	old := f.relay
	f.start(t, Options{Page: "https://pair.example/second"})
	_ = old.Close()
	eventually(t, "the listing at the new relay", func() bool { return f.listed() == 1 })
	eventually(t, "the replacement page", func() bool {
		return slices.Equal(p.Pages(), []RelayPage{{Relay: f.url, Page: "https://pair.example/second"}})
	})
}

// blockingDiscovery stalls every listing until released.
type blockingDiscovery struct {
	*Relay
	started chan struct{}
	release chan struct{}
}

func (b *blockingDiscovery) Serve(rs *keywire.RelaySession, st *keywire.Stream) {
	select {
	case b.started <- struct{}{}:
	default:
	}
	<-b.release
	st.Reset(keywire.CodeCancel)
}

// Closing the Network stops the Publisher at once, a send blocked or not.
func TestPublishStopsWithTheNetwork(t *testing.T) {
	f := newFixture(t, Options{})
	d, _ := New(Options{})
	block := &blockingDiscovery{Relay: d, started: make(chan struct{}, 1), release: make(chan struct{})}
	relay, err := keywire.NewRelay(relayConfig(d, block))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Close() })
	t.Cleanup(func() { close(block.release) })
	var h http.Handler = relay
	f.handler.Store(&h)
	a := newNode(t, f, "Synthetic A")
	p := newPublisher(t, a, PublisherOptions{})
	_, _ = p.Publish(Listing{Nearby: true})
	select {
	case <-block.started:
	case <-time.After(10 * time.Second):
		t.Fatal("no send")
	}
	_ = a.net.Close()
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the Publisher outlived its Network")
	}
}

// PublisherOptions' timeout and backoff are bounded.
func TestPublisherOptionsChecked(t *testing.T) {
	for _, o := range []PublisherOptions{
		{Timeout: time.Millisecond}, {Timeout: 2 * time.Minute},
		{Backoff: time.Millisecond}, {Backoff: 2 * time.Hour},
		{Backoff: time.Minute, MaxBackoff: time.Second}, {MaxBackoff: 2 * time.Hour},
	} {
		if _, err := o.withDefaults(); err == nil {
			t.Errorf("%+v taken", o)
		}
	}
	o, err := PublisherOptions{Backoff: 10 * time.Minute}.withDefaults()
	if err != nil || o.MaxBackoff != 10*time.Minute {
		t.Fatalf("a backoff past the default most: %+v, %v", o, err)
	}
}

func TestPublisherPages(t *testing.T) {
	for _, page := range []string{"https://pair.example/join", ""} {
		t.Run(page, func(t *testing.T) {
			f := newFixture(t, Options{Page: page})
			a := newNode(t, f, "Synthetic A")
			p := newPublisher(t, a, PublisherOptions{})
			if _, err := p.Publish(Listing{}); err != nil {
				t.Fatal(err)
			}
			eventually(t, "listing answered", func() bool { return len(f.statuses()) != 0 })
			if page == "" {
				if got := p.Pages(); len(got) != 0 {
					t.Fatalf("unexpected pages: %v", got)
				}
				return
			}
			select {
			case <-p.Changed():
			case <-time.After(2 * time.Second):
				t.Fatal("no page change")
			}
			want := []RelayPage{{Relay: f.url, Page: page}}
			if got := p.Pages(); !slices.Equal(got, want) {
				t.Fatalf("pages %v, want %v", got, want)
			}
			got := p.Pages()
			got[0].Page = "changed"
			if !slices.Equal(p.Pages(), want) {
				t.Fatal("Pages aliases publisher state")
			}
			_ = f.relay.Close()
			eventually(t, "page removed", func() bool { return len(p.Pages()) == 0 })
			select {
			case <-p.Changed():
			case <-time.After(2 * time.Second):
				t.Fatal("no removal signal")
			}
			p.Close()
			<-p.done
			if _, ok := <-p.Changed(); ok {
				t.Fatal("change channel still open")
			}
		})
	}
}

// A refresh lists new Info under the code already shown, and asks for a
// listing with no ReachTTL of its own.
func TestRefreshKeepsTheReachCode(t *testing.T) {
	f := newFixture(t, Options{})
	a := newNode(t, f, "Synthetic A")
	p := newPublisher(t, a, PublisherOptions{})
	code, err := p.Publish(Listing{Nearby: true, ReachTTL: time.Minute, Info: []byte("i")})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Refresh(Listing{Nearby: true, Info: []byte("j")}); err != nil || p.Code() != code {
		t.Fatalf("refresh: %v, code %q, want %q", err, p.Code(), code)
	}
	eventually(t, "the refreshed listing under the same code", func() bool {
		c, n := f.reach(t, code)
		return c == 200 && n.Info == "ag"
	})
	if err := p.Refresh(Listing{ReachTTL: time.Minute}); err == nil {
		t.Fatal("a refresh drew a code")
	}
}
