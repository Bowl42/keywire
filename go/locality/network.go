package locality

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	keywire "github.com/Bowl42/keywire/go"
	"golang.org/x/net/ipv4"
)

var group = net.UDPAddr{IP: net.IPv4(239, 255, 42, 61), Port: 4261}

// Options describe one node's listener, whose identity signs fresh challenges.
// TCPPort is the node's WebSocket listener; proofs always authorize /ws only.
type Options struct {
	Domain  keywire.Domain
	Network keywire.NetworkID
	HostKey keywire.Key
	Signer  keywire.Signer
	Roster  *keywire.Roster
	TCPPort uint16
}

type limiter struct {
	mu    sync.Mutex
	since time.Time
	count int
}

func (l *limiter) take() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if time.Since(l.since) >= time.Second {
		l.since = time.Now()
		l.count = 0
	}
	if l.count == 8 {
		return false
	}
	l.count++
	return true
}

func interfaces() ([]net.Interface, []netip.Prefix) {
	all, _ := net.Interfaces()
	var found []net.Interface
	var prefixes []netip.Prefix
	for _, iface := range all {
		if len(found) >= 32 {
			break
		}
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagMulticast == 0 {
			continue
		}
		addresses, _ := iface.Addrs()
		kept := false
		for _, address := range addresses {
			if len(prefixes) >= 64 {
				break
			}
			p, err := netip.ParsePrefix(address.String())
			if err != nil || !p.Addr().Is4() || p.Addr().IsLoopback() {
				continue
			}
			prefixes = append(prefixes, p.Masked())
			kept = true
		}
		if kept {
			found = append(found, iface)
		}
	}
	return found, prefixes
}
func request(kind byte, network keywire.NetworkID, host keywire.Key) []byte {
	out := make([]byte, 65)
	out[0] = kind
	copy(out[1:], network[:])
	copy(out[33:], host[:])
	return out
}
func target(b []byte, kind byte, network keywire.NetworkID, host keywire.Key) bool {
	return len(b) >= 65 && b[0] == kind && slices.Equal(b[1:33], network[:]) && slices.Equal(b[33:65], host[:])
}

// Serve listens for local discovery and unicast proof requests. It returns an
// error when local discovery is unavailable; the application's existing paths
// can continue. Closing or cancelling stops only these discovery sockets.
func Serve(ctx context.Context, opts Options) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opts.Roster == nil || opts.TCPPort == 0 || opts.Signer.Public() == ([32]byte{}) {
		return nil, errors.New("locality: a roster and TCP port are required")
	}
	ifaces, _ := interfaces()
	if len(ifaces) == 0 {
		return nil, errors.New("locality: no multicast IPv4 interface")
	}
	discovery, err := net.ListenMulticastUDP("udp4", &ifaces[0], &group)
	if err != nil {
		return nil, err
	}
	d := ipv4.NewPacketConn(discovery)
	joined := map[int]net.Interface{ifaces[0].Index: ifaces[0]}
	for _, iface := range ifaces[1:] {
		if d.JoinGroup(&iface, &group) == nil {
			joined[iface.Index] = iface
		}
	}
	proof, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		_ = discovery.Close()
		return nil, err
	}
	p := ipv4.NewPacketConn(proof)
	if err = p.SetTTL(1); err == nil {
		err = p.SetControlMessage(ipv4.FlagDst, true)
	}
	if err != nil {
		_ = discovery.Close()
		_ = proof.Close()
		return nil, err
	}
	var once sync.Once
	done := make(chan struct{})
	closeAll := func() { once.Do(func() { close(done); _ = discovery.Close(); _ = proof.Close() }) }
	stop := context.AfterFunc(ctx, closeAll)
	closeFunc := func() { stop(); closeAll() }
	rate := &limiter{}
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
			}
			current, _ := interfaces()
			for index, iface := range joined {
				if !slices.ContainsFunc(current, func(next net.Interface) bool { return next.Index == index && next.Name == iface.Name }) {
					_ = d.LeaveGroup(&iface, &group)
					delete(joined, index)
				}
			}
			for _, iface := range current {
				if _, ok := joined[iface.Index]; !ok && d.JoinGroup(&iface, &group) == nil {
					joined[iface.Index] = iface
				}
			}
		}
	}()
	go func() {
		buffer := make([]byte, 66)
		for {
			n, from, err := discovery.ReadFromUDPAddrPort(buffer)
			if err != nil {
				return
			}
			if n != 65 || !target(buffer[:n], 0, opts.Network, opts.HostKey) || !rate.take() {
				continue
			}
			_, prefixes := interfaces()
			if !onLink(from.Addr(), prefixes) {
				continue
			}
			_, _ = proof.WriteToUDPAddrPort(request(0, opts.Network, opts.HostKey), from)
		}
	}()
	go func() {
		buffer := make([]byte, 98)
		for {
			n, control, from, err := p.ReadFrom(buffer)
			if err != nil {
				return
			}
			addr, ok := from.(*net.UDPAddr)
			if !ok || control == nil || n != 97 || !target(buffer[:n], 1, opts.Network, opts.HostKey) || !rate.take() {
				continue
			}
			source, ok := netip.AddrFromSlice(addr.IP)
			if !ok {
				continue
			}
			destination, ok := netip.AddrFromSlice(control.Dst)
			if !ok {
				continue
			}
			destination = destination.Unmap()
			_, prefixes := interfaces()
			if !onLink(source, prefixes) || !onLink(destination, prefixes) {
				continue
			}
			nonce := [32]byte(buffer[65:97])
			st, err := keywire.SignStatement(opts.Signer, opts.Network, purpose, statementData(nonce, netip.AddrPortFrom(destination, opts.TCPPort)), opts.Domain)
			if err != nil {
				continue
			}
			b, err := encodeResponse(st, opts.Roster.SignerProof(opts.Signer.Public()))
			if err != nil {
				continue
			}
			_, _ = proof.WriteToUDP(b, addr)
		}
	}()
	return closeFunc, nil
}

// Find discovers and proves one pinned remote node on an on-link IPv4 address.
// The caller bounds discovery with ctx. At most four observed discovery hints
// are challenged, each with a fresh nonce sent by unicast to the observed source.
// A hint alone cannot authorize a TCP request, including if its source is spoofed.
func Find(ctx context.Context, domain keywire.Domain, network keywire.NetworkID, host keywire.Key) (Proof, error) {
	if err := ctx.Err(); err != nil {
		return Proof{}, err
	}
	ifaces, prefixes := interfaces()
	if len(ifaces) == 0 {
		return Proof{}, errors.New("locality: no multicast IPv4 interface")
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return Proof{}, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	// Discovery is bounded even when the caller supplied no deadline.
	deadline := time.Now().Add(time.Second)
	if due, ok := ctx.Deadline(); ok && due.Before(deadline) {
		deadline = due
	}
	_ = conn.SetDeadline(deadline)
	p := ipv4.NewPacketConn(conn)
	if err = p.SetTTL(1); err != nil {
		return Proof{}, err
	}
	if err = p.SetMulticastTTL(1); err != nil {
		return Proof{}, err
	}
	_ = p.SetMulticastLoopback(true)
	for _, iface := range ifaces {
		if p.SetMulticastInterface(&iface) == nil {
			_, _ = conn.WriteToUDP(request(0, network, host), &group)
		}
	}
	outstanding := make(map[netip.AddrPort][32]byte, 4)
	buffer := make([]byte, maxResponse+1)
	for {
		n, source, err := conn.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return Proof{}, err
		}
		source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
		if !onLink(source.Addr(), prefixes) || n > maxResponse {
			continue
		}
		b := buffer[:n]
		if n == 65 && target(b, 0, network, host) {
			if _, seen := outstanding[source]; seen || len(outstanding) == 4 {
				continue
			}
			var nonce [32]byte
			if _, err = rand.Read(nonce[:]); err != nil {
				return Proof{}, err
			}
			outstanding[source] = nonce
			_, _ = conn.WriteToUDPAddrPort(append(request(1, network, host), nonce[:]...), source)
			continue
		}
		nonce, ok := outstanding[source]
		if !ok {
			continue
		}
		if proof, err := verify(domain, network, host, nonce, source.Addr(), b, prefixes, time.Now()); err == nil {
			return proof, nil
		}
	}
}
