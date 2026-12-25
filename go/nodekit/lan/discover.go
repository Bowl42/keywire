package lan

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/mdns"
	keywire "github.com/openvandra/keywire/go"
)

// MaxFound bounds the Nodes one Discover reports.
const MaxFound = 32

// Found is a Node advertised on the local network.
type Found struct {
	Name        string
	NetworkName string
	Network     keywire.NetworkID
	Key         keywire.Key
	// URL is where it takes knocks, at an address on a network this
	// device is on if it lists one.
	URL string
}

// Discover listens for Nodes advertised under service for wait, and
// reports those found, by name. Advertisements that are not as Advertiser
// makes them are passed over.
func Discover(ctx context.Context, service string, wait time.Duration) ([]Found, error) {
	if !ValidService(service) {
		return nil, errors.New("lan: not a DNS-SD service type ValidService takes")
	}
	entries := make(chan *mdns.ServiceEntry, MaxFound)
	found := map[keywire.Key]Found{}
	local := localPrefixes()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for e := range entries {
			f, ok := found1(e, service, local)
			if _, seen := found[f.Key]; ok && (seen || len(found) < MaxFound) {
				found[f.Key] = f
			}
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	params := mdns.DefaultParams(service)
	params.Entries, params.Timeout, params.DisableIPv6, params.Logger = entries, wait, true, quiet
	err := mdns.QueryContext(ctx, params)
	close(entries)
	<-done
	list := make([]Found, 0, len(found))
	for _, f := range found {
		list = append(list, f)
	}
	slices.SortFunc(list, func(a, b Found) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Key.String(), b.Key.String()))
	})
	return list, err
}

// found1 reads an answer, which may be for any service: the library passes
// on all it hears.
func found1(e *mdns.ServiceEntry, service string, local []netip.Prefix) (Found, bool) {
	if !strings.HasSuffix(e.Name, "."+service+".local.") {
		return Found{}, false
	}
	var resolved netip.Addr
	if a, ok := netip.AddrFromSlice(e.AddrV4.To4()); ok {
		resolved = a
	}
	return readFields(e.InfoFields, unescape, e.Port, resolved, local)
}

// readFields reads an advertisement's TXT entries, each value through
// value, for a Node taking knocks at port; resolved, when valid, is the
// address it was heard from or resolved to, one more beside those listed.
func readFields(fields []string, value func(string) string, port int, resolved netip.Addr, local []netip.Prefix) (Found, bool) {
	if port <= 0 || port > 65535 || len(fields) == 0 || fields[0] != txtVersion {
		return Found{}, false
	}
	values := map[string]string{}
	for _, field := range fields[1:] {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			return Found{}, false
		}
		if _, twice := values[k]; twice {
			return Found{}, false
		}
		// Keys this version does not know are left for later ones.
		values[k] = value(v)
	}
	network, ok1 := hexKey(values["net"])
	key, ok2 := hexKey(values["key"])
	name, networkName, path := values["name"], values["network"], values["path"]
	_, named := values["network"]
	if !ok1 || !ok2 || !keywire.ValidName(name) || named && !keywire.ValidName(networkName) || len(path) > maxPath || !strings.HasPrefix(path, "/") {
		return Found{}, false
	}
	var addrs []netip.Addr
	listed := strings.Split(values["addrs"], ",")
	if len(listed) > MaxAddrs {
		return Found{}, false
	}
	for _, s := range listed {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() || a.String() != s {
			return Found{}, false
		}
		addrs = append(addrs, a)
	}
	// The address resolved is one of those listed, or another.
	if resolved.IsValid() {
		addrs = append(addrs, resolved)
	}
	addr, ok := reachable(addrs, local)
	url := "ws://" + net.JoinHostPort(addr.String(), strconv.Itoa(port)) + path
	if !ok || !keywire.ValidEndpoint(url) {
		return Found{}, false
	}
	return Found{Name: name, NetworkName: networkName, Network: keywire.NetworkID(network), Key: keywire.Key(key), URL: url}, true
}

// reachable picks the first local network address on one of local's
// networks, or failing that the first local network address.
func reachable(addrs []netip.Addr, local []netip.Prefix) (netip.Addr, bool) {
	var first netip.Addr
	for _, a := range addrs {
		if !Local(a) && !a.IsLoopback() {
			continue
		}
		for _, p := range local {
			// A network's own address names no host on it.
			if p.Contains(a) && (a != p.Addr() || p.Bits() >= 31) {
				return a, true
			}
		}
		if !first.IsValid() {
			first = a
		}
	}
	return first, first.IsValid()
}

// localPrefixes are the IPv4 networks this device is on.
func localPrefixes() []netip.Prefix {
	addrs, _ := net.InterfaceAddrs()
	var local []netip.Prefix
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if p, err := netip.ParsePrefix(n.String()); err == nil && p.Addr().Is4() {
				local = append(local, p.Masked())
			}
		}
	}
	return local
}

// unescape reverses DNS presentation escapes, \X and \DDD, which the
// library leaves in TXT values.
func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		if i+3 < len(s) && digits(s[i+1:i+4]) {
			if n, _ := strconv.Atoi(s[i+1 : i+4]); n < 256 {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i+1])
		i++
	}
	return b.String()
}

// hexKey reads 32 bytes in lowercase hex.
func hexKey(s string) ([32]byte, bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 || hex.EncodeToString(b) != s {
		return [32]byte{}, false
	}
	return [32]byte(b), true
}

func digits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
