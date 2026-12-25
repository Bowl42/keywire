package lan

import (
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/hashicorp/mdns"
	keywire "github.com/openvandra/keywire/go"
)

// Whatever TXT a host on the LAN sends, discovery finds a Node only with a
// valid name and an endpoint on a local network address (see Local).
func FuzzFound(f *testing.F) {
	f.Add(strings.Join(entry(testAdvert()).InfoFields, "\n"), uint16(7878))
	f.Add("v=1\nnet=\\999\naddrs=,", uint16(1))
	local := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	f.Fuzz(func(t *testing.T, txt string, port uint16) {
		e := &mdns.ServiceEntry{Name: "Node." + testService + ".local.", AddrV4: net.IPv4(192, 168, 1, 20), Port: int(port), InfoFields: strings.Split(txt, "\n")}
		found, ok := found1(e, testService, local)
		if !ok {
			return
		}
		u, err := netip.ParseAddrPort(strings.SplitN(found.URL, "/", 4)[2])
		if !keywire.ValidName(found.Name) || !keywire.ValidEndpoint(found.URL) || err != nil || !Local(u.Addr()) && !u.Addr().IsLoopback() || u.Port() != port {
			t.Fatalf("%q found as %+v", txt, found)
		}
	})
}

// Whatever datagram a host sends, an answer is read only as the query's,
// and a Node found from it has a valid name and a local endpoint.
func FuzzAnswer(f *testing.F) {
	body, _ := encodeAnswer(testAdvert())
	f.Add(body)
	f.Add([]byte("kwa1"))
	local := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = readQuery(b, testService)
		fields, port, ok := readAnswer(b, [16]byte{})
		if !ok {
			return
		}
		found, ok := readFields(fields, func(v string) string { return v }, port, netip.MustParseAddr("192.168.1.20"), local)
		if ok && (!keywire.ValidName(found.Name) || !keywire.ValidEndpoint(found.URL)) {
			t.Fatalf("%x found as %+v", b, found)
		}
	})
}
