package lan

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

var testGroup = netip.MustParseAddr("239.255.0.42")

func TestValidGroup(t *testing.T) {
	for _, s := range []string{"224.0.0.167", "239.255.0.42", "239.0.0.1"} {
		if !ValidGroup(netip.MustParseAddr(s)) {
			t.Errorf("%s refused", s)
		}
	}
	for _, s := range []string{"224.0.1.1", "230.1.2.3", "10.0.0.1", "ff02::fb"} {
		if ValidGroup(netip.MustParseAddr(s)) {
			t.Errorf("%s taken", s)
		}
	}
}

func TestAnAnswerIsNeverLargerThanItsQuery(t *testing.T) {
	a := testAdvert()
	a.Name, a.NetworkName = strings.Repeat("n", 64), strings.Repeat("w", 64)
	a.Path = "/" + strings.Repeat("p", maxPath-1)
	a.Addrs = nil
	for i := range MaxAddrs {
		a.Addrs = append(a.Addrs, netip.AddrFrom4([4]byte{192, 168, 100, byte(100 + i)}))
	}
	body, err := encodeAnswer(a)
	if err != nil || len(body) > QuerySize {
		t.Fatalf("answer of %d bytes: %v", len(body), err)
	}
	if q := encodeQuery([16]byte{1}, testService); len(q) != QuerySize {
		t.Fatalf("query of %d bytes", len(q))
	}
}

func TestQueriesAndAnswersRead(t *testing.T) {
	nonce := [16]byte{7, 7}
	q := encodeQuery(nonce, testService)
	if got, ok := readQuery(q, testService); !ok || got != nonce {
		t.Fatal("query not read")
	}
	for name, b := range map[string][]byte{
		"short":         q[:QuerySize-1],
		"other service": encodeQuery(nonce, "_other._tcp"),
		"other magic":   append([]byte("kwq2"), q[4:]...),
		"too long":      append(bytes.Clone(q), make([]byte, maxDatagram)...),
	} {
		if _, ok := readQuery(b, testService); ok {
			t.Errorf("%s query read", name)
		}
	}

	a := testAdvert()
	body, err := encodeAnswer(a)
	if err != nil {
		t.Fatal(err)
	}
	copy(body[4:20], nonce[:])
	fields, port, ok := readAnswer(body, nonce)
	if !ok || port != 7878 {
		t.Fatalf("answer not read: %v %d", ok, port)
	}
	local := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	f, ok := readFields(fields, func(v string) string { return v }, port, netip.MustParseAddr("10.0.0.5"), local)
	want := Found{Name: a.Name, NetworkName: a.NetworkName, Network: a.Network, Key: a.Key, URL: "ws://10.0.0.5:7878/knock"}
	if !ok || f != want {
		t.Fatalf("found %+v %v", f, ok)
	}
	if _, _, ok := readAnswer(body, [16]byte{8}); ok {
		t.Error("an answer to another query was read")
	}
	if _, _, ok := readAnswer(append(bytes.Clone(body), 9), nonce); ok {
		t.Error("an answer with a truncated entry was read")
	}
}

func TestScanHosts(t *testing.T) {
	count := func(s ...string) int {
		var ps []netip.Prefix
		for _, p := range s {
			ps = append(ps, netip.MustParsePrefix(p))
		}
		return len(scanHosts(ps))
	}
	for want, nets := range map[int][]string{
		254:          {"192.168.1.20/24"},
		1022:         {"10.1.2.3/22"},
		2:            {"10.0.0.1/30"},
		0:            {"100.100.1.1/32", "10.0.0.1/31"},
		MaxScanHosts: {"10.1.2.3/22", "192.168.1.20/24"},
	} {
		if got := count(nets...); got != want {
			t.Errorf("%v: %d hosts, want %d", nets, got, want)
		}
	}
	// A larger network is asked only around the device's own address.
	hosts := scanHosts([]netip.Prefix{netip.MustParsePrefix("10.20.30.40/16")})
	if len(hosts) != 254 || hosts[0] != netip.MustParseAddr("10.20.30.1") || hosts[253] != netip.MustParseAddr("10.20.30.254") {
		t.Fatalf("hosts %v … %v (%d)", hosts[0], hosts[len(hosts)-1], len(hosts))
	}
}

func TestLimiter(t *testing.T) {
	var l limiter
	now := time.Now()
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	for range answersPerSource {
		if !l.allow(a, now) {
			t.Fatal("refused within the limit")
		}
	}
	if l.allow(a, now) || !l.allow(b, now) {
		t.Fatal("one source's limit is not its own")
	}
	if !l.allow(a, now.Add(time.Second)) {
		t.Fatal("not allowed again a second later")
	}
}

func freeUDPPort(t *testing.T) uint16 {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	return uint16(c.LocalAddr().(*net.UDPAddr).Port)
}

func TestAdvertiserAnswersAScan(t *testing.T) {
	port := freeUDPPort(t)
	a := testAdvert()
	a.Datagrams = &Datagrams{Group: testGroup, Port: port}
	var adv Advertiser
	if err := adv.Set(a); err != nil {
		t.Fatal(err)
	}
	defer adv.Close()
	found, err := scan(t.Context(), testService, testGroup, []uint16{port}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, 500*time.Millisecond)
	if err != nil || len(found) != 1 || found[0].Key != a.Key || !strings.HasSuffix(found[0].URL, ":7878/knock") {
		t.Fatalf("found %+v: %v", found, err)
	}
	// Another service's scan hears nothing.
	found, _ = scan(t.Context(), "_other._tcp", testGroup, []uint16{port}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, 300*time.Millisecond)
	if len(found) != 0 {
		t.Fatalf("other service found %+v", found)
	}
	// Withdrawn, it answers no more.
	adv.Stop()
	found, _ = scan(t.Context(), testService, testGroup, []uint16{port}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, 300*time.Millisecond)
	if len(found) != 0 {
		t.Fatalf("found %+v after Stop", found)
	}
}

func TestAnswersToOneSourceAreBounded(t *testing.T) {
	port := freeUDPPort(t)
	a := testAdvert()
	a.Datagrams = &Datagrams{Group: testGroup, Port: port}
	var adv Advertiser
	if err := adv.Set(a); err != nil {
		t.Fatal(err)
	}
	defer adv.Close()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	to := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	q := encodeQuery([16]byte{3}, testService)
	for range answersPerSource + 4 {
		if _, err := conn.WriteToUDPAddrPort(q, to); err != nil {
			t.Fatal(err)
		}
	}
	got := 0
	buf := make([]byte, maxDatagram)
	_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	for {
		n, _, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			break
		}
		if n > QuerySize {
			t.Fatalf("answer of %d bytes", n)
		}
		got++
	}
	if got != answersPerSource {
		t.Fatalf("%d answers, want %d", got, answersPerSource)
	}
}

// Scanning the network itself needs one, which not every machine running
// tests is on.
func TestScanOnTheNetwork(t *testing.T) {
	if os.Getenv("KEYWIRE_LAN_TEST") == "" {
		t.Skip("set KEYWIRE_LAN_TEST=1 to scan the local network")
	}
	port := freeUDPPort(t)
	addrs, _ := Addresses()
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
	a.Datagrams = &Datagrams{Group: testGroup, Port: port}
	var adv Advertiser
	if err := adv.Set(a); err != nil {
		t.Fatal(err)
	}
	defer adv.Close()
	start := time.Now()
	found, err := Scan(t.Context(), testService, testGroup, []uint16{port}, time.Second)
	if err != nil || len(found) != 1 || found[0].Key != a.Key {
		t.Fatalf("found %+v: %v", found, err)
	}
	t.Logf("scanned in %v", time.Since(start))
}
