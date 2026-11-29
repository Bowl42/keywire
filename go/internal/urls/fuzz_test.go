package urls

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
)

// A URL the grammar takes is one Go's parser reads to the same text, with
// a host and nothing the grammar leaves out; its host is a name, or an
// address in canonical form, and its port in range.
func FuzzURL(f *testing.F) {
	raw, err := os.ReadFile("../../../testdata/vectors/urls.json")
	if err != nil {
		f.Fatal(err)
	}
	var v map[string]json.RawMessage
	if err := json.Unmarshal(raw, &v); err != nil {
		f.Fatal(err)
	}
	var set struct {
		Valid   []string
		Invalid []struct{ URL string }
	}
	_ = json.Unmarshal(v["endpoint"], &set)
	for _, s := range set.Valid {
		f.Add(s)
	}
	for _, c := range set.Invalid {
		f.Add(c.URL)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !Endpoint(s) {
			if HostPort(s) && !Endpoint("ws://"+s) {
				t.Fatalf("host and port %q is no endpoint's", s)
			}
			return
		}
		u, err := url.Parse(s)
		if err != nil || u.String() != s || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.Host == "" {
			t.Fatalf("%q taken, but parses as %#v (%v)", s, u, err)
		}
		if u.Scheme != "ws" && u.Scheme != "wss" {
			t.Fatalf("%q taken with scheme %q", s, u.Scheme)
		}
		host := u.Hostname()
		if a, err := netip.ParseAddr(host); err == nil {
			if a.String() != host || a.Is4In6() || a.Zone() != "" {
				t.Fatalf("%q has a host address in another form", s)
			}
		} else if host != strings.ToLower(host) {
			t.Fatalf("%q has a host name not in lowercase", s)
		}
		if p := u.Port(); p != "" {
			n, err := strconv.Atoi(p)
			if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
				t.Fatalf("%q has port %q", s, p)
			}
		}
	})
}
