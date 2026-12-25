package keywire

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openvandra/keywire/go/dialpolicy"
	"github.com/openvandra/keywire/go/internal/portmap"
)

const (
	portMapLifetime = 2 * time.Hour
	// portMapWait bounds asking the router, within a path's setup.
	portMapWait = 3 * time.Second
	// portMapRetry is how long a router that would not map is left alone,
	// unless the network changes first.
	portMapRetry = 10 * time.Minute
	// portMapPriority is that of a server-reflexive candidate on its own
	// interface (RFC 8445 section 5.1.2.1).
	portMapPriority = 100<<24 | 65535<<8 | 255
)

// portMapper asks the home router to forward a public UDP port to the local
// one of each peer-to-peer path, so that a peer behind a NAT that punching
// cannot cross still reaches this one.
type portMapper struct {
	// mu keeps to one request to the router at a time.
	mu        sync.Mutex
	skipUntil time.Time
	gateway   func() (netip.Addr, error)
	source    func(netip.Addr) (netip.Addr, error)
	mapPort   func(context.Context, netip.Addr, netip.AddrPort, time.Duration) (portmap.Mapping, error)
	unmapPort func(context.Context, netip.Addr, portmap.Mapping, netip.AddrPort) error
}

func newPortMapper(policy dialpolicy.Policy) *portMapper {
	return &portMapper{gateway: portmap.Gateway, source: portmap.Source,
		mapPort: func(ctx context.Context, gateway netip.Addr, local netip.AddrPort, lifetime time.Duration) (portmap.Mapping, error) {
			return portmap.Map(dialpolicy.WithPolicy(ctx, policy), gateway, local, lifetime)
		},
		unmapPort: func(ctx context.Context, gateway netip.Addr, mapping portmap.Mapping, local netip.AddrPort) error {
			return portmap.Unmap(dialpolicy.WithPolicy(ctx, policy), gateway, mapping, local)
		},
	}
}

// reset has the next path ask the router again, as on a network change.
func (m *portMapper) reset() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.skipUntil = time.Time{}
	m.mu.Unlock()
}

// mapPath adds to sdp, a local description, a candidate at a port the router
// forwards to its host candidate towards the router. release removes the
// mapping; it is a no-op when none was made.
func (m *portMapper) mapPath(ctx context.Context, sdp string) (string, func()) {
	if m == nil {
		return sdp, func() {}
	}
	ctx, cancel := context.WithTimeout(ctx, portMapWait)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	if time.Now().Before(m.skipUntil) {
		return sdp, func() {}
	}
	gateway, err := m.gateway()
	if err != nil {
		m.skipUntil = time.Now().Add(portMapRetry)
		return sdp, func() {}
	}
	source, err := m.source(gateway)
	if err != nil {
		return sdp, func() {}
	}
	line, local, ok := hostCandidate(sdp, source)
	if !ok {
		return sdp, func() {}
	}
	mapping, err := m.mapPort(ctx, gateway, local, portMapLifetime)
	if err != nil {
		m.skipUntil = time.Now().Add(portMapRetry)
		return sdp, func() {}
	}
	candidate := fmt.Sprintf("a=candidate:keywiremap 1 udp %d %s %d typ srflx raddr %s rport %d",
		portMapPriority, mapping.External.Addr(), mapping.External.Port(), local.Addr(), local.Port())
	sdp = strings.Replace(sdp, line, line+"\r\n"+candidate, 1)
	return sdp, m.keep(ctx, gateway, local, mapping)
}

// keep renews mapping until the returned func removes it.
func (m *portMapper) keep(base context.Context, gateway netip.Addr, local netip.AddrPort, mapping portmap.Mapping) func() {
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			renew := time.NewTimer(time.Until(mapping.Expires) / 2)
			select {
			case <-done:
				renew.Stop()
				ctx, cancel := context.WithTimeout(context.WithoutCancel(base), portMapWait)
				m.mu.Lock()
				_ = m.unmapPort(ctx, gateway, mapping, local)
				m.mu.Unlock()
				cancel()
				return
			case <-renew.C:
			}
			ctx, cancel := context.WithTimeout(context.WithoutCancel(base), portMapWait)
			m.mu.Lock()
			next, err := m.mapPort(ctx, gateway, local, portMapLifetime)
			m.mu.Unlock()
			cancel()
			if err == nil {
				mapping = next
			} else if time.Until(mapping.Expires) < time.Minute {
				// Lapsed; the path goes on as it was punched.
				<-done
				return
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() { close(done) })
	}
}

// hostCandidate finds in sdp the UDP host candidate at address, and returns
// its line and transport address.
func hostCandidate(sdp string, address netip.Addr) (string, netip.AddrPort, bool) {
	for line := range strings.Lines(sdp) {
		line = strings.TrimRight(line, "\r\n")
		rest, ok := strings.CutPrefix(line, "a=candidate:")
		if !ok {
			continue
		}
		// foundation component transport priority address port typ type
		f := strings.Fields(rest)
		if len(f) < 8 || !strings.EqualFold(f[2], "udp") || f[6] != "typ" || f[7] != "host" {
			continue
		}
		addr, err := netip.ParseAddr(f[4])
		port, perr := strconv.ParseUint(f[5], 10, 16)
		if err != nil || perr != nil || addr.Unmap() != address || port == 0 {
			continue
		}
		return line, netip.AddrPortFrom(address, uint16(port)), true
	}
	return "", netip.AddrPort{}, false
}
