package lan

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/hashicorp/mdns"
	keywire "github.com/openvandra/keywire/go"
)

// MaxAddrs bounds the addresses an advertisement lists, keeping its TXT
// entry within DNS's 255 bytes.
const MaxAddrs = 12

// maxPath bounds Advert.Path, in bytes.
const maxPath = 64

// txtVersion is an advertisement's first TXT entry.
const txtVersion = "v=1"

// quiet discards the library's logging of what it cannot do.
var quiet = log.New(io.Discard, "", 0)

// Advert is what a Node advertises.
type Advert struct {
	// Service is the application's service type; see ValidService.
	Service string
	Network keywire.NetworkID
	// Key is the Node's static key.
	Key keywire.Key
	// Name is the Node's, and NetworkName its Network's or empty, as a
	// device about to join shows them.
	Name        string
	NetworkName string
	// Port and Path are where the Node takes knocks on each of Addrs:
	// ws://addr:Port/Path. Path starts with "/" and is at most 64 bytes.
	Port uint16
	Path string
	// Addrs are the IPv4 local network addresses at which it does: 1 to
	// MaxAddrs distinct ones. A device takes one on a network it is on.
	Addrs []netip.Addr
	// Datagrams, when set, is where the Node also answers datagram
	// queries; see Scan.
	Datagrams *Datagrams
}

// check refuses an advertisement that discovery would not take.
func (a Advert) check() error {
	// The count is checked before anything is copied: Addrs may be any size.
	if len(a.Addrs) == 0 || len(a.Addrs) > MaxAddrs {
		return errors.New("lan: Advert.Addrs must be 1 to 12 distinct IPv4 local network addresses")
	}
	addrs := slices.Clone(a.Addrs)
	slices.SortFunc(addrs, netip.Addr.Compare)
	switch {
	case !ValidService(a.Service):
		return errors.New("lan: Advert.Service is not a DNS-SD service type ValidService takes")
	case a.Key == keywire.Key{} || a.Network == keywire.NetworkID{}:
		return errors.New("lan: Advert.Key and Network are required")
	case !keywire.ValidName(a.Name) || a.NetworkName != "" && !keywire.ValidName(a.NetworkName):
		return errors.New("lan: Advert.Name and NetworkName must be names a roster takes")
	case a.Port == 0 || len(a.Path) > maxPath || !strings.HasPrefix(a.Path, "/") || !keywire.ValidEndpoint("ws://10.0.0.1:1"+a.Path):
		return errors.New("lan: Advert.Port and Path must make URLs keywire takes")
	case len(addrs) == 0 || len(addrs) > MaxAddrs || len(slices.Compact(addrs)) != len(a.Addrs) || slices.ContainsFunc(addrs, func(addr netip.Addr) bool { return !addr.Is4() || !Local(addr) }):
		return errors.New("lan: Advert.Addrs must be 1 to 12 distinct IPv4 local network addresses")
	}
	if a.Datagrams != nil {
		return a.Datagrams.check()
	}
	return nil
}

// instance is the advertisement's instance and host name. It is the key's,
// as two Nodes may share a name and the library does not rename one that
// clashes; the name people see travels in the TXT.
func (a Advert) instance() string { return "kw-" + a.Key.String()[:16] }

func (a Advert) txt() []string {
	listed := make([]string, len(a.Addrs))
	for i, addr := range a.Addrs {
		listed[i] = addr.String()
	}
	txt := []string{txtVersion, "net=" + hex.EncodeToString(a.Network[:]), "key=" + a.Key.String(), "path=" + a.Path, "addrs=" + strings.Join(listed, ","), "name=" + a.Name}
	if a.NetworkName != "" {
		txt = append(txt, "network="+a.NetworkName)
	}
	return txt
}

// Advertiser advertises one Advert at a time. The zero value advertises
// nothing.
type Advertiser struct {
	mu      sync.Mutex
	closed  bool
	current []string
	server  *mdns.Server
	answers *answerer
}

// Set advertises ad in place of what was.
func (a *Advertiser) Set(ad Advert) error {
	if err := ad.check(); err != nil {
		return err
	}
	txt := ad.txt()
	key := append([]string{ad.Service}, txt...)
	if d := ad.Datagrams; d != nil {
		key = append(key, fmt.Sprintf("datagrams=%s:%d", d.Group, d.Port))
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return errors.New("lan: advertiser closed")
	}
	if slices.Equal(key, a.current) {
		return nil
	}
	a.stopLocked()
	ips := make([]net.IP, len(ad.Addrs))
	for i, addr := range ad.Addrs {
		ips[i] = addr.AsSlice()
	}
	zone, err := mdns.NewMDNSService(ad.instance(), ad.Service, "", ad.instance()+".local.", int(ad.Port), ips, txt)
	if err != nil {
		return err
	}
	server, err := mdns.NewServer(&mdns.Config{Zone: zone, Logger: quiet})
	if err != nil {
		return err
	}
	a.server, a.current = server, key
	if ad.Datagrams == nil {
		return nil
	}
	// Multicast DNS goes on advertising if datagrams cannot be answered,
	// as when another process holds the port.
	answers, err := answer(ad, *ad.Datagrams)
	if err != nil {
		return fmt.Errorf("lan: answering datagrams: %w", err)
	}
	a.answers = answers
	return nil
}

// Stop withdraws the advertisement.
func (a *Advertiser) Stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stopLocked()
}

// Close withdraws the advertisement for good.
func (a *Advertiser) Close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.closed = true
	a.stopLocked()
}

func (a *Advertiser) stopLocked() {
	if a.server != nil {
		_ = a.server.Shutdown()
		a.server, a.current = nil, nil
	}
	if a.answers != nil {
		a.answers.close()
		a.answers = nil
	}
}
