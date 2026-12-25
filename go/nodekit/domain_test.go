package nodekit

import (
	keywire "github.com/openvandra/keywire/go"
	"testing"
	"time"
)

func TestDomainReopen(t *testing.T) {
	d, _ := keywire.NewDomain("example.alpha")
	ids, records := MemoryIdentity(), keywire.MemoryRosterStore()
	n, err := Open(ids, records, Self{Name: "Owner"}, time.Now, d)
	if err != nil {
		t.Fatal(err)
	}
	if !n.Identity.Genesis(d) || n.Identity.Genesis() || n.Config().Domain != d {
		t.Fatal("domain lost at creation")
	}
	again, err := Open(ids, records, Self{}, time.Now, d)
	if err != nil {
		t.Fatal(err)
	}
	if again.Config().Domain != d {
		t.Fatal("domain lost at reopen")
	}
	if _, err := Open(ids, records, Self{}, time.Now); err == nil {
		t.Fatal("opened under wrong domain")
	}
}
