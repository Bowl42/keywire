package nodekit

import (
	"context"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

func ownRecord(n *Node) keywire.Owner {
	for _, o := range n.Roster.Owners() {
		if o.NoiseKey == n.Identity.Keypair.Public {
			return o
		}
	}
	return keywire.Owner{}
}

func TestPublisherSignsOnceChangesSettle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, err := Open(MemoryIdentity(), MemoryRosterStore(), Self{Name: "Synthetic Node"}, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		p := &Publisher{Node: n, Failed: func(err error) { t.Error(err) }}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go p.Run(ctx)
		says := func(endpoint string) bool { return slices.Equal(ownRecord(n).Endpoints, []string{endpoint}) }
		set := func(endpoint string) {
			t.Helper()
			if err := p.Set(Record{Self: Self{Name: "Synthetic Node", Meta: []byte("synthetic meta")}, Endpoints: []string{endpoint}, Relays: []string{"wss://relay.example"}}); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		set("ws://192.168.1.2:8080/a")
		time.Sleep(DefaultPublishDebounce - time.Millisecond)
		synctest.Wait()
		if says("ws://192.168.1.2:8080/a") {
			t.Fatal("signed before changes settled")
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if !says("ws://192.168.1.2:8080/a") || string(ownRecord(n).Meta) != "synthetic meta" || !slices.Equal(ownRecord(n).Relays, []string{"wss://relay.example"}) {
			t.Fatalf("record %+v", ownRecord(n))
		}
		// Another change waits out the throttle after the last record.
		set("ws://192.168.1.2:8080/b")
		time.Sleep(DefaultPublishThrottle - time.Millisecond)
		synctest.Wait()
		if says("ws://192.168.1.2:8080/b") {
			t.Fatal("signed within the throttle")
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if !says("ws://192.168.1.2:8080/b") {
			t.Fatal("not signed after the throttle")
		}
		set("ws://192.168.1.2:8080/c")
		if err := p.Flush(); err != nil || !says("ws://192.168.1.2:8080/c") {
			t.Fatalf("flush: %v", err)
		}
		records := len(n.Roster.Records())
		time.Sleep(DefaultPublishThrottle)
		synctest.Wait()
		if len(n.Roster.Records()) != records {
			t.Fatal("signed a record saying nothing new")
		}
	})
}

func TestPublisherRefusesRecordsARosterDoesNot(t *testing.T) {
	p := &Publisher{}
	many := []string{"ws://a.example", "ws://b.example", "ws://c.example", "ws://d.example", "ws://e.example", "ws://f.example", "ws://g.example"}
	for name, rec := range map[string]Record{
		"no name":         {},
		"meta too long":   {Self: Self{Name: "N", Meta: make([]byte, keywire.MaxMeta+1)}},
		"endpoint":        {Self: Self{Name: "N"}, Endpoints: []string{"http://a.example"}},
		"endpoint twice":  {Self: Self{Name: "N"}, Endpoints: []string{"ws://a.example", "ws://a.example"}},
		"seven endpoints": {Self: Self{Name: "N"}, Endpoints: many},
		"relay limit":     {Self: Self{Name: "N"}, Relays: make([]string, keywire.MaxRelays+1)},
	} {
		if err := p.Set(rec); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPublisherKeepsLegacyBootstrapWithManyRelays(t *testing.T) {
	n, err := Open(MemoryIdentity(), MemoryRosterStore(), Self{Name: "Synthetic Node"}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	p := &Publisher{Node: n}
	urls := []string{"wss://one.example/", "wss://two.example/", "wss://three.example/", "wss://four.example/", "wss://five.example/"}
	if err := p.Set(Record{Self: Self{Name: "Synthetic Node"}, Relays: urls}); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := ownRecord(n).Relays; !slices.Equal(got, urls[:2]) {
		t.Fatalf("bootstrap: %v", got)
	}
	before := n.Roster.Records()
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	if !slices.EqualFunc(before, n.Roster.Records(), func(a, b []byte) bool { return slices.Equal(a, b) }) {
		t.Fatal("unchanged bootstrap signed again")
	}
}
