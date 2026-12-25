package lan

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/mdns"
	keywire "github.com/openvandra/keywire/go"
)

const testService = "_kwtest._tcp"

func TestValidService(t *testing.T) {
	for _, s := range []string{"_kwtest._tcp", "_a._tcp", "_a1-b._tcp", "_abcdefghijklmno._tcp"} {
		if !ValidService(s) {
			t.Errorf("%s refused", s)
		}
	}
	for _, s := range []string{"", "_tcp", "kwtest._tcp", "_._tcp", "_KW._tcp", "_kw._udp", "_-kw._tcp", "_kw-._tcp", "_k--w._tcp", "_123._tcp", "_abcdefghijklmnop._tcp", "_k_w._tcp", "_kw._tcp.local"} {
		if ValidService(s) {
			t.Errorf("%s taken", s)
		}
	}
}

func testAdvert() Advert {
	return Advert{
		Service: testService, Network: keywire.NetworkID{1}, Key: keywire.Key{2},
		Name: "Synthetic Node’s", NetworkName: "Synthetic home", Port: 7878, Path: "/knock",
		Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("10.0.0.5")},
	}
}

func TestAdvertsDiscoveryWouldNotTakeAreRefused(t *testing.T) {
	if err := testAdvert().check(); err != nil {
		t.Fatal(err)
	}
	many := make([]netip.Addr, MaxAddrs+1)
	for i := range many {
		many[i] = netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)})
	}
	for name, mod := range map[string]func(*Advert){
		"service":      func(a *Advert) { a.Service = "_KW._tcp" },
		"no key":       func(a *Advert) { a.Key = keywire.Key{} },
		"no network":   func(a *Advert) { a.Network = keywire.NetworkID{} },
		"no name":      func(a *Advert) { a.Name = "" },
		"network name": func(a *Advert) { a.NetworkName = " x" },
		"no port":      func(a *Advert) { a.Port = 0 },
		"relative":     func(a *Advert) { a.Path = "knock" },
		"query":        func(a *Advert) { a.Path = "/knock?x" },
		"long path":    func(a *Advert) { a.Path = "/" + strings.Repeat("a", maxPath) },
		"no addrs":     func(a *Advert) { a.Addrs = nil },
		"many addrs":   func(a *Advert) { a.Addrs = many },
		"twice":        func(a *Advert) { a.Addrs = append(a.Addrs, a.Addrs[0]) },
		"public":       func(a *Advert) { a.Addrs = []netip.Addr{netip.MustParseAddr("8.8.8.8")} },
		"IPv6":         func(a *Advert) { a.Addrs = []netip.Addr{netip.MustParseAddr("fd00::1")} },
	} {
		a := testAdvert()
		mod(&a)
		if err := a.check(); err == nil {
			t.Errorf("%s: taken", name)
		}
		var adv Advertiser
		if err := adv.Set(a); err == nil {
			t.Errorf("%s: advertised", name)
		}
	}
}

// entry is what the library hands over for a, with its TXT escaped as on
// the wire.
func entry(a Advert) *mdns.ServiceEntry {
	txt := a.txt()
	for i, f := range txt {
		var b strings.Builder
		for _, c := range []byte(f) {
			if c >= 0x80 {
				fmt.Fprintf(&b, `\%03d`, c)
			} else {
				b.WriteByte(c)
			}
		}
		txt[i] = b.String()
	}
	return &mdns.ServiceEntry{Name: a.instance() + "." + a.Service + ".local.", AddrV4: net.IPv4(192, 168, 1, 20), Port: int(a.Port), InfoFields: txt}
}

func TestDiscoveryReadsWhatIsAdvertised(t *testing.T) {
	a := testAdvert()
	local := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	f, ok := found1(entry(a), testService, local)
	want := Found{Name: a.Name, NetworkName: a.NetworkName, Network: a.Network, Key: a.Key, URL: "ws://10.0.0.5:7878/knock"}
	if !ok || f != want {
		t.Fatalf("found %+v %v", f, ok)
	}
	// With no listed address on a network of its own, the first local one.
	if f, _ := found1(entry(a), testService, nil); f.URL != "ws://192.168.1.20:7878/knock" {
		t.Fatalf("found %s", f.URL)
	}
	for name, mod := range map[string]func(*mdns.ServiceEntry){
		"other service":  func(e *mdns.ServiceEntry) { e.Name = "Printer._ipp._tcp.local." },
		"other version":  func(e *mdns.ServiceEntry) { e.InfoFields[0] = "v=2" },
		"no port":        func(e *mdns.ServiceEntry) { e.Port = 0 },
		"no key":         func(e *mdns.ServiceEntry) { e.InfoFields = slices.Delete(e.InfoFields, 2, 3) },
		"key twice":      func(e *mdns.ServiceEntry) { e.InfoFields = append(e.InfoFields, e.InfoFields[2]) },
		"upper key":      func(e *mdns.ServiceEntry) { e.InfoFields[2] = strings.ToUpper(e.InfoFields[2]) },
		"short net":      func(e *mdns.ServiceEntry) { e.InfoFields[1] = "net=01" },
		"bare field":     func(e *mdns.ServiceEntry) { e.InfoFields = append(e.InfoFields, "x") },
		"bad name":       func(e *mdns.ServiceEntry) { e.InfoFields[5] = "name=" },
		"bad path":       func(e *mdns.ServiceEntry) { e.InfoFields[3] = "path=/a b" },
		"padded addr":    func(e *mdns.ServiceEntry) { e.InfoFields[4] = "addrs=010.0.0.5" },
		"public only":    func(e *mdns.ServiceEntry) { e.InfoFields[4] = "addrs=8.8.8.8"; e.AddrV4 = nil },
		"public address": func(e *mdns.ServiceEntry) { e.InfoFields[4] = "addrs=8.8.4.4"; e.AddrV4 = net.IPv4(8, 8, 8, 8) },
	} {
		e := entry(a)
		mod(e)
		if f, ok := found1(e, testService, local); ok {
			t.Errorf("%s: found %+v", name, f)
		}
	}
	e := entry(a)
	e.InfoFields = append(e.InfoFields, "later=field")
	if _, ok := found1(e, testService, local); !ok {
		t.Fatal("a field of a later version was not left alone")
	}
}

func TestUnescape(t *testing.T) {
	for in, want := range map[string]string{`a\.b`: "a.b", `\226\128\153`: "’", `\+12x`: "+12x", `end\`: `end\`, `\999`: "999"} {
		if got := unescape(in); got != want {
			t.Errorf("unescape(%q) = %q, want %q", in, got, want)
		}
	}
}

// Advertising and discovering over the network itself needs multicast,
// which not every machine running tests has.
func TestAdvertiseAndDiscoverOnTheNetwork(t *testing.T) {
	if os.Getenv("KEYWIRE_LAN_TEST") == "" {
		t.Skip("set KEYWIRE_LAN_TEST=1 to advertise and discover over multicast")
	}
	addrs, err := Addresses()
	if err != nil {
		t.Fatal(err)
	}
	a := testAdvert()
	a.Addrs = nil
	for _, addr := range addrs {
		if addr.Is4() && len(a.Addrs) < MaxAddrs {
			a.Addrs = append(a.Addrs, addr)
		}
	}
	if len(a.Addrs) == 0 {
		t.Skip("no IPv4 local network address")
	}
	var adv Advertiser
	if err := adv.Set(a); err != nil {
		t.Fatal(err)
	}
	defer adv.Close()
	found, err := Discover(t.Context(), testService, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].Key != a.Key || found[0].Name != a.Name || !strings.HasSuffix(found[0].URL, ":7878/knock") {
		t.Fatalf("found %+v", found)
	}
}
