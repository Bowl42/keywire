package lan

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/nodekit"
)

func addrs(s ...string) []netip.Addr {
	out := make([]netip.Addr, len(s))
	for i, a := range s {
		out[i] = netip.MustParseAddr(a)
	}
	return out
}

func TestEndpointsOrderAndSkips(t *testing.T) {
	got, err := Endpoints("ws", "desk", addrs(
		"fd00::7", "192.168.1.5", "fe80::1", "::ffff:10.0.0.2", "0.0.0.0", "127.0.0.1",
		"224.0.0.251", "::1", "192.168.1.5", "2001:db8::9",
	), 8443, "/ws")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ws://desk.local:8443/ws",
		"ws://192.168.1.5:8443/ws",
		"ws://10.0.0.2:8443/ws",
		"ws://[fd00::7]:8443/ws",
		"ws://[2001:db8::9]:8443/ws",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestEndpointsSkipsZoned(t *testing.T) {
	got, err := Endpoints("ws", "", []netip.Addr{netip.MustParseAddr("fd00::1").WithZone("en0")}, 1, "/")
	if err != nil || len(got) != 0 {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestEndpointsWSS(t *testing.T) {
	got, err := Endpoints("wss", "desk", addrs("10.1.2.3", "fd00::1"), 443, "/k")
	want := []string{"wss://desk.local:443/k", "wss://10.1.2.3:443/k", "wss://[fd00::1]:443/k"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestEndpointsNoHost(t *testing.T) {
	got, err := Endpoints("ws", "", addrs("10.1.2.3"), 80, "/k")
	if err != nil || !slices.Equal(got, []string{"ws://10.1.2.3:80/k"}) {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestEndpointsRefuses(t *testing.T) {
	ok := addrs("10.1.2.3")
	for name, call := range map[string]func() ([]string, error){
		"port 0":       func() ([]string, error) { return Endpoints("ws", "a", ok, 0, "/") },
		"no slash":     func() ([]string, error) { return Endpoints("ws", "a", ok, 1, "ws") },
		"empty path":   func() ([]string, error) { return Endpoints("ws", "a", ok, 1, "") },
		"long path":    func() ([]string, error) { return Endpoints("ws", "a", ok, 1, "/"+strings.Repeat("a", 64)) },
		"bad path":     func() ([]string, error) { return Endpoints("ws", "a", ok, 1, "/a b") },
		"host .local":  func() ([]string, error) { return Endpoints("ws", "a.local", ok, 1, "/") },
		"host upper":   func() ([]string, error) { return Endpoints("ws", "Desk", ok, 1, "/") },
		"host hyphen":  func() ([]string, error) { return Endpoints("ws", "-a", ok, 1, "/") },
		"host long":    func() ([]string, error) { return Endpoints("ws", strings.Repeat("a", 64), ok, 1, "/") },
		"65 addresses": func() ([]string, error) { return Endpoints("ws", "a", make([]netip.Addr, 65), 1, "/") },
		"scheme http":  func() ([]string, error) { return Endpoints("http", "a", ok, 1, "/") },
		"scheme empty": func() ([]string, error) { return Endpoints("", "a", ok, 1, "/") },
	} {
		if got, err := call(); err == nil {
			t.Errorf("%s: took it: %q", name, got)
		}
	}
}

func TestEndpointsLongestHostFits(t *testing.T) {
	for _, scheme := range []string{"ws", "wss"} {
		got, err := Endpoints(scheme, strings.Repeat("a", 63), nil, 65535, "/"+strings.Repeat("p", 40))
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || !keywire.ValidEndpoint(got[0]) {
			t.Fatalf("got %q", got)
		}
	}
}

func TestEndpointsFeedNodekit(t *testing.T) {
	many := make([]netip.Addr, 0, 64)
	for i := range 64 {
		many = append(many, netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}))
	}
	lanURLs, err := Endpoints("ws", "desk", many, 9000, "/ws")
	if err != nil || len(lanURLs) != 64 {
		t.Fatalf("%d URLs, %v", len(lanURLs), err)
	}
	// A host and 64 addresses make 65 URLs: the last address gives way.
	if lanURLs[0] != "ws://desk.local:9000/ws" || lanURLs[63] != "ws://10.0.0.63:9000/ws" {
		t.Fatalf("kept %q … %q", lanURLs[0], lanURLs[63])
	}
	merged, err := nodekit.MergeEndpoints(lanURLs)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged) != 6 || merged[0] != "ws://desk.local:9000/ws" || merged[1] != "ws://10.0.0.1:9000/ws" {
		t.Fatalf("merged %q", merged)
	}
}

func TestAdvertEndpoints(t *testing.T) {
	ad := Advert{
		Service: testService, Network: keywire.NetworkID{1}, Key: keywire.Key{0xab, 0xcd},
		Name: "desk", Port: 7000, Path: "/knock", Addrs: addrs("192.168.0.9"),
	}
	got, err := ad.Endpoints()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ws://kw-abcd000000000000.local:7000/knock", "ws://192.168.0.9:7000/knock"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	ad.Port = 0
	if _, err := ad.Endpoints(); err == nil {
		t.Fatal("took an advertisement it would not publish")
	}
}

// An advertisement's addresses are counted before they are copied.
func TestAdvertCountBeforeCopy(t *testing.T) {
	ad := Advert{
		Service: testService, Network: keywire.NetworkID{1}, Key: keywire.Key{1},
		Name: "desk", Port: 7000, Path: "/knock", Addrs: make([]netip.Addr, 1<<20),
	}
	allocs := testing.AllocsPerRun(5, func() {
		if _, err := ad.Endpoints(); err == nil {
			t.Fatal("took 1<<20 addresses")
		}
	})
	if allocs > 4 {
		t.Fatalf("%v allocations refusing 1<<20 addresses", allocs)
	}
}
