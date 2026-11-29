package discovery

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func request(remote string, header ...string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/nearby", nil)
	req.RemoteAddr = remote
	for _, v := range header {
		req.Header.Add("X-Client-IP", v)
	}
	return req
}

func TestClientAddress(t *testing.T) {
	direct, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	proxied, err := New(Options{ClientIPHeader: "X-Client-IP", TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("::ffff:192.0.2.9/128")}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		r     *Relay
		req   *http.Request
		want  string
		error bool
	}{
		{"direct", direct, request("198.51.100.4:5000"), "198.51.100.4", false},
		{"direct ignores the header", direct, request("198.51.100.4:5000", "203.0.113.1"), "198.51.100.4", false},
		{"mapped", direct, request("[::ffff:198.51.100.4]:5000"), "198.51.100.4", false},
		{"zone", direct, request("[fe80::1%en0]:5000"), "fe80::1", false},
		{"no port", direct, request("198.51.100.4"), "", true},
		{"trusted proxy", proxied, request("10.1.2.3:5000", "203.0.113.1"), "203.0.113.1", false},
		{"trusted proxy, padded", proxied, request("10.1.2.3:5000", " 203.0.113.1\t"), "203.0.113.1", false},
		{"trusted proxy, mapped prefix", proxied, request("192.0.2.9:5000", "2001:db8::1"), "2001:db8::1", false},
		{"trusted proxy, mapped header", proxied, request("10.1.2.3:5000", "::ffff:203.0.113.1"), "203.0.113.1", false},
		{"untrusted peer", proxied, request("198.51.100.4:5000", "203.0.113.1"), "198.51.100.4", false},
		{"missing", proxied, request("10.1.2.3:5000"), "", true},
		{"repeated", proxied, request("10.1.2.3:5000", "203.0.113.1", "203.0.113.1"), "", true},
		{"list", proxied, request("10.1.2.3:5000", "203.0.113.1, 203.0.113.2"), "", true},
		{"comma", proxied, request("10.1.2.3:5000", "203.0.113.1,"), "", true},
		{"port", proxied, request("10.1.2.3:5000", "203.0.113.1:80"), "", true},
		{"bracketed", proxied, request("10.1.2.3:5000", "[2001:db8::1]"), "", true},
		{"zoned", proxied, request("10.1.2.3:5000", "fe80::1%en0"), "", true},
		{"name", proxied, request("10.1.2.3:5000", "relay.example"), "", true},
		{"empty", proxied, request("10.1.2.3:5000", ""), "", true},
	} {
		got, err := c.r.clientAddr(c.req)
		if (err != nil) != c.error || err == nil && got.String() != c.want {
			t.Errorf("%s: %v %v", c.name, got, err)
		}
		if a, ok := c.r.ClientAddr(c.req); ok != !c.error || ok && a != got {
			t.Errorf("%s: registration resolved %v %v unlike lookups", c.name, a, ok)
		}
	}
}

func TestOptionsChecked(t *testing.T) {
	long := "https://" + strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + ".example"
	for name, opts := range map[string]Options{
		"wildcard":             {Origins: []string{"*"}},
		"null":                 {Origins: []string{"null"}},
		"path":                 {Origins: []string{"https://app.example/"}},
		"query":                {Origins: []string{"https://app.example?x"}},
		"user info":            {Origins: []string{"https://user@app.example"}},
		"fragment":             {Origins: []string{"https://app.example#x"}},
		"ws":                   {Origins: []string{"wss://app.example"}},
		"upper case":           {Origins: []string{"HTTPS://APP.EXAMPLE"}},
		"too long":             {Origins: []string{long}},
		"twice":                {Origins: []string{"https://app.example", "https://app.example"}},
		"17 origins":           {Origins: strings.Split(strings.Repeat("https://a.example ", 17), " ")[:17]},
		"header alone":         {ClientIPHeader: "X-Client-IP"},
		"proxies alone":        {TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
		"bad header":           {ClientIPHeader: "X Client", TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
		"invalid prefix":       {ClientIPHeader: "X-Client-IP", TrustedProxies: []netip.Prefix{{}}},
		"65 proxies":           {ClientIPHeader: "X-Client-IP", TrustedProxies: make([]netip.Prefix, 65)},
		"unknown same network": {SameNetwork: PrivateNetworks + 1},
	} {
		if _, err := New(opts); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if len(long) <= 200 {
		t.Fatal("the long origin is not past 200 bytes")
	}
	if _, err := New(Options{Origins: []string{"https://app.example", "http://localhost:8080", "https://[2001:db8::1]:8443", "http://192.0.2.1"}}); err != nil {
		t.Fatal(err)
	}
}

func TestSameNetworkPolicies(t *testing.T) {
	a := netip.MustParseAddr
	for _, c := range []struct {
		rule SameNetwork
		x, y string
		want bool
	}{
		{SameAddress, "203.0.113.1", "203.0.113.1", true},
		{SameAddress, "203.0.113.1", "203.0.113.2", false},
		{SameAddress, "10.1.2.3", "192.168.50.7", false},
		{SameAddress, "10.1.2.3", "10.1.2.4", false},
		{SameAddress, "::1", "127.0.0.1", false},
		{SameAddress, "2001:db8::1", "2001:db8::2", false},
		{SameAddressOrIPv6Prefix64, "2001:db8::1", "2001:db8::2", true},
		{SameAddressOrIPv6Prefix64, "2001:db8::1", "2001:db8:0:1::1", false},
		{SameAddressOrIPv6Prefix64, "10.1.2.3", "10.1.2.4", false},
		{SameAddressOrIPv6Prefix64, "203.0.113.1", "203.0.113.1", true},
		{PrivateNetworks, "10.1.2.3", "192.168.50.7", true},
		{PrivateNetworks, "::1", "fe80::1", true},
		{PrivateNetworks, "10.1.2.3", "203.0.113.1", false},
		{PrivateNetworks, "203.0.113.1", "203.0.113.2", false},
	} {
		if got := c.rule.match(a(c.x), a(c.y)); got != c.want {
			t.Errorf("rule %d %s %s: %v", c.rule, c.x, c.y, got)
		}
	}
	for _, rule := range []SameNetwork{SameAddress, SameAddressOrIPv6Prefix64, PrivateNetworks} {
		if rule.match(netip.Addr{}, netip.Addr{}) || rule.match(netip.Addr{}, a("10.0.0.1")) {
			t.Errorf("rule %d matched an unknown address", rule)
		}
	}
}
