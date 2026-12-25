package lan

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"golang.org/x/net/ipv4"
)

// Datagram discovery is for networks where multicast DNS does not get
// through. A device asks by UDP: once by multicast to a group the
// application names, and once by unicast to each host of its own local
// IPv4 networks, which no router or access point has to pass on as
// multicast. A Node answers each query to the asker alone, with what its
// multicast DNS advertisement holds. As with multicast DNS, an answer
// proves nothing: the knock's handshake does.
//
// An answer is never larger than the query it answers, every Node answers
// a source at most a few times a second, and only sources on a local
// network: a forged source gains nothing larger than what it sent.

// QuerySize is the size of a query. Queries are padded to it so that an
// answer, at most this size, is never larger than its query.
const QuerySize = 1024

// MaxScanHosts bounds the hosts one Scan asks by unicast, over all of this
// device's networks.
const MaxScanHosts = 1024

// maxDatagram is the largest datagram read: one Ethernet frame's payload.
const maxDatagram = 1500

// maxAnswerFields bounds the TXT entries an answer carries.
const maxAnswerFields = 16

const (
	// answersPerSource and answersPerSecond bound how often a Node answers
	// one source, and all, each second; maxSources bounds those counted.
	answersPerSource = 4
	answersPerSecond = 256
	maxSources       = 1024
)

var (
	queryMagic  = [4]byte{'k', 'w', 'q', '1'}
	answerMagic = [4]byte{'k', 'w', 'a', '1'}
)

// Datagrams is where a Node also answers datagram queries.
type Datagrams struct {
	// Group is the IPv4 multicast group the application's devices ask at;
	// see ValidGroup.
	Group netip.Addr
	// Port is the UDP port at which the Node answers, which devices ask at.
	Port uint16
}

var (
	localGroups  = netip.MustParsePrefix("224.0.0.0/24")
	scopedGroups = netip.MustParsePrefix("239.0.0.0/8")
)

// ValidGroup reports whether g is a multicast group for datagram discovery:
// an IPv4 one of the local network (224.0.0.0/24) or administratively
// scoped (239.0.0.0/8), neither of which routers pass beyond the network.
func ValidGroup(g netip.Addr) bool {
	return g.Is4() && (localGroups.Contains(g) || scopedGroups.Contains(g))
}

func (d Datagrams) check() error {
	if !ValidGroup(d.Group) || d.Port == 0 {
		return errors.New("lan: Datagrams needs a group ValidGroup takes and a port")
	}
	return nil
}

// encodeQuery is a query for service with nonce, padded to QuerySize.
func encodeQuery(nonce [16]byte, service string) []byte {
	b := make([]byte, QuerySize)
	copy(b, queryMagic[:])
	copy(b[4:], nonce[:])
	b[20] = byte(len(service))
	copy(b[21:], service)
	return b
}

// readQuery reads a query for service, returning its nonce.
func readQuery(b []byte, service string) ([16]byte, bool) {
	if len(b) < QuerySize || len(b) > maxDatagram || [4]byte(b[:4]) != queryMagic {
		return [16]byte{}, false
	}
	n := int(b[20])
	if 21+n > len(b) || string(b[21:21+n]) != service {
		return [16]byte{}, false
	}
	return [16]byte(b[4:20]), true
}

// encodeAnswer is the answer to every query, its nonce left zero: the
// port at which the Node takes knocks, then its TXT entries, each as a
// DNS character string (a length byte, then the bytes).
func encodeAnswer(ad Advert) ([]byte, error) {
	b := append(answerMagic[:], make([]byte, 16)...)
	b = binary.BigEndian.AppendUint16(b, ad.Port)
	for _, field := range ad.txt() {
		if len(field) > 255 {
			return nil, errors.New("lan: an advertisement entry exceeds 255 bytes")
		}
		b = append(b, byte(len(field)))
		b = append(b, field...)
	}
	if len(b) > QuerySize {
		return nil, errors.New("lan: an answer exceeds QuerySize")
	}
	return b, nil
}

// readAnswer reads an answer to the query with nonce: the port at which
// the Node takes knocks and its TXT entries.
func readAnswer(b []byte, nonce [16]byte) ([]string, int, bool) {
	if len(b) < 23 || len(b) > QuerySize || [4]byte(b[:4]) != answerMagic || [16]byte(b[4:20]) != nonce {
		return nil, 0, false
	}
	port := int(binary.BigEndian.Uint16(b[20:22]))
	var fields []string
	for rest := b[22:]; len(rest) > 0; {
		n := int(rest[0])
		if 1+n > len(rest) || len(fields) == maxAnswerFields {
			return nil, 0, false
		}
		fields = append(fields, string(rest[1:1+n]))
		rest = rest[1+n:]
	}
	return fields, port, true
}

// limiter counts answers in one-second windows.
type limiter struct {
	window time.Time
	total  int
	per    map[netip.Addr]int
}

func (l *limiter) allow(a netip.Addr, now time.Time) bool {
	if l.per == nil {
		l.per = map[netip.Addr]int{}
	}
	if now.Sub(l.window) >= time.Second || now.Before(l.window) {
		l.window, l.total = now, 0
		clear(l.per)
	}
	n, counted := l.per[a]
	if l.total >= answersPerSecond || n >= answersPerSource || !counted && len(l.per) >= maxSources {
		return false
	}
	l.total++
	l.per[a] = n + 1
	return true
}

// answerer answers datagram queries for one advertisement.
type answerer struct {
	conn    *net.UDPConn
	service string
	answer  []byte
	done    chan struct{}
}

func answer(ad Advert, d Datagrams) (*answerer, error) {
	body, err := encodeAnswer(ad)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: int(d.Port)})
	if err != nil {
		return nil, err
	}
	// Joining fails where an interface takes no multicast; unicast queries
	// are still answered there.
	pc := ipv4.NewPacketConn(conn)
	group := &net.UDPAddr{IP: d.Group.AsSlice()}
	for _, ifi := range multicastInterfaces() {
		_ = pc.JoinGroup(&ifi, group)
	}
	a := &answerer{conn: conn, service: ad.Service, answer: body, done: make(chan struct{})}
	go a.serve()
	return a, nil
}

func (a *answerer) serve() {
	defer close(a.done)
	var limit limiter
	buf := make([]byte, maxDatagram+1)
	out := make([]byte, len(a.answer))
	for {
		n, from, err := a.conn.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		nonce, ok := readQuery(buf[:n], a.service)
		addr := from.Addr().Unmap()
		if !ok || from.Port() == 0 || !Local(addr) && !addr.IsLoopback() || len(out) > n || !limit.allow(addr, time.Now()) {
			continue
		}
		copy(out, a.answer)
		copy(out[4:20], nonce[:])
		_, _ = a.conn.WriteToUDPAddrPort(out, from)
	}
}

func (a *answerer) close() {
	_ = a.conn.Close()
	<-a.done
}

// multicastInterfaces are the interfaces that are up and take multicast.
func multicastInterfaces() []net.Interface {
	interfaces, _ := net.Interfaces()
	return slices.DeleteFunc(interfaces, func(ifi net.Interface) bool {
		return ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagMulticast == 0
	})
}

// Scan asks for Nodes of service by datagram, at each of ports: by
// multicast to group, and by unicast to each host of this device's local
// IPv4 networks (its own /24 of a larger one; MaxScanHosts in all). It
// reports, by name, those that answer within wait, at most MaxFound.
func Scan(ctx context.Context, service string, group netip.Addr, ports []uint16, wait time.Duration) ([]Found, error) {
	return scan(ctx, service, group, ports, scanHosts(ownNetworks()), wait)
}

func scan(ctx context.Context, service string, group netip.Addr, ports []uint16, hosts []netip.Addr, wait time.Duration) ([]Found, error) {
	if !ValidService(service) || !ValidGroup(group) || len(ports) == 0 || len(ports) > 4 || slices.Contains(ports, 0) {
		return nil, errors.New("lan: Scan needs a service ValidService takes, a group ValidGroup takes and 1 to 4 ports")
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		ask(ctx, conn, encodeQuery(nonce, service), group, ports, hosts)
	}()
	defer func() { cancel(); <-sent }()

	local := localPrefixes()
	found := map[keywire.Key]Found{}
	buf := make([]byte, maxDatagram)
	for ctx.Err() == nil {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			// Some systems report an unreachable port on the next read.
			continue
		}
		fields, port, ok := readAnswer(buf[:n], nonce)
		addr := from.Addr().Unmap()
		if !ok || !Local(addr) && !addr.IsLoopback() {
			continue
		}
		f, ok := readFields(fields, func(v string) string { return v }, port, addr, local)
		if _, seen := found[f.Key]; ok && (seen || len(found) < MaxFound) {
			found[f.Key] = f
		}
	}
	return sorted(found), nil
}

// ask sends the query by multicast on each interface, then by unicast to
// each host, a few at a time so as not to overrun the socket's buffer.
func ask(ctx context.Context, conn *net.UDPConn, query []byte, group netip.Addr, ports []uint16, hosts []netip.Addr) {
	pc := ipv4.NewPacketConn(conn)
	_ = pc.SetMulticastTTL(1)
	_ = pc.SetMulticastLoopback(true)
	for _, ifi := range multicastInterfaces() {
		if pc.SetMulticastInterface(&ifi) != nil {
			continue
		}
		for _, port := range ports {
			_, _ = conn.WriteToUDPAddrPort(query, netip.AddrPortFrom(group, port))
		}
	}
	sent := 0
	for _, host := range hosts {
		for _, port := range ports {
			if ctx.Err() != nil {
				return
			}
			to := netip.AddrPortFrom(host, port)
			if _, err := conn.WriteToUDPAddrPort(query, to); err != nil {
				// A full buffer empties in a moment.
				time.Sleep(5 * time.Millisecond)
				_, _ = conn.WriteToUDPAddrPort(query, to)
			}
			if sent++; sent%64 == 0 {
				time.Sleep(2 * time.Millisecond)
			}
		}
	}
}

// ownNetworks are this device's local IPv4 networks, each with its own
// address, on interfaces that are up and not loopback.
func ownNetworks() []netip.Prefix {
	interfaces, _ := net.Interfaces()
	var out []netip.Prefix
	for _, ifi := range interfaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if p, err := netip.ParsePrefix(n.String()); err == nil && p.Addr().Is4() && Local(p.Addr()) {
					out = append(out, p)
				}
			}
		}
	}
	return out
}

// scanHosts are the hosts to ask by unicast on networks: each whole
// network of 1024 addresses or fewer, or else the /24 holding the device's
// address; never a network's own or broadcast address, nor any of a /31 or
// /32, whose only other end is a point-to-point link's. At most
// MaxScanHosts, the first networks first.
func scanHosts(networks []netip.Prefix) []netip.Addr {
	var hosts []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, p := range networks {
		if p.Bits() > 30 {
			continue
		}
		if p.Bits() < 22 {
			p = netip.PrefixFrom(p.Addr(), 24)
		}
		p = p.Masked()
		base := binary.BigEndian.Uint32(p.Addr().AsSlice())
		size := uint32(1) << (32 - p.Bits())
		for i := uint32(1); i < size-1; i++ {
			if len(hosts) == MaxScanHosts {
				return hosts
			}
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], base+i)
			if a := netip.AddrFrom4(b); !seen[a] {
				seen[a] = true
				hosts = append(hosts, a)
			}
		}
	}
	return hosts
}

// Look finds Nodes of service both ways at once for wait: by multicast DNS
// and by datagram (see Scan). It reports them by name, one per key, and an
// error only if neither way could look.
func Look(ctx context.Context, service string, group netip.Addr, ports []uint16, wait time.Duration) ([]Found, error) {
	var (
		wg        sync.WaitGroup
		mdnsFound []Found
		mdnsErr   error
	)
	wg.Go(func() { mdnsFound, mdnsErr = Discover(ctx, service, wait) })
	scanned, scanErr := Scan(ctx, service, group, ports, wait)
	wg.Wait()
	if mdnsErr != nil && scanErr != nil {
		return nil, fmt.Errorf("lan: %w; %w", mdnsErr, scanErr)
	}
	found := map[keywire.Key]Found{}
	for _, f := range slices.Concat(mdnsFound, scanned) {
		// Multicast DNS's comes first and stands.
		if _, seen := found[f.Key]; !seen && len(found) < MaxFound {
			found[f.Key] = f
		}
	}
	return sorted(found), nil
}

func sorted(found map[keywire.Key]Found) []Found {
	list := make([]Found, 0, len(found))
	for _, f := range found {
		list = append(list, f)
	}
	slices.SortFunc(list, func(a, b Found) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Key.String(), b.Key.String()))
	})
	return list
}
