package locality

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/nodekit"
)

func TestNativeDiscoveryAndPacketDestination(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native responder requires IPv4 destination control messages")
	}
	ifaces, prefixes := interfaces()
	if len(ifaces) == 0 {
		t.Skip("no multicast LAN interface")
	}
	addresses, err := ifaces[0].Addrs()
	if err != nil {
		t.Fatal(err)
	}
	var local netip.Addr
	for _, raw := range addresses {
		prefix, err := netip.ParsePrefix(raw.String())
		if err == nil && onLink(prefix.Addr(), prefixes) {
			local = prefix.Addr()
			break
		}
	}
	if !local.IsValid() {
		t.Skip("no usable LAN address")
	}
	// The group's port is shared with any application on this machine that
	// serves discovery, and the kernel hands a shared port's unicast to one
	// socket only: use a port of the test's own.
	free, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	port := free.LocalAddr().(*net.UDPAddr).Port
	_ = free.Close()
	defer func(p int) { group.Port = p }(group.Port)
	group.Port = port
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	node, err := nodekit.Open(nodekit.MemoryIdentity(), keywire.MemoryRosterStore(), nodekit.Self{Name: "Synthetic"}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{Network: node.Identity.Network, HostKey: node.Identity.Keypair.Public, Signer: node.Identity.Signer(), Roster: node.Roster, TCPPort: 18479}
	closeServer, err := Serve(ctx, opts)
	if err != nil {
		t.Skipf("native discovery socket unavailable (multicast or port %d): %v", group.Port, err)
	}
	defer closeServer()
	proof, err := Find(ctx, keywire.Domain{}, opts.Network, opts.HostKey)
	if err != nil {
		t.Skipf("multicast exchange unavailable: %v", err)
	}
	if proof.at.Port() != opts.TCPPort || !onLink(proof.at.Addr(), prefixes) {
		t.Fatal("wrong destination", proof.at)
	}
	// An actual loopback sender must receive no reflection, even when it knows the identity.
	loop, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = loop.Close() }()
	_ = loop.SetDeadline(time.Now().Add(50 * time.Millisecond))
	for range 9 {
		_, _ = loop.WriteToUDPAddrPort(request(0, opts.Network, opts.HostKey), netip.AddrPortFrom(local, uint16(group.Port)))
	}
	if _, _, err = loop.ReadFromUDP(make([]byte, maxResponse)); err == nil {
		t.Fatal("reflected to loopback source")
	}
	client, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	_ = client.SetDeadline(time.Now().Add(time.Second))
	_, err = client.WriteToUDPAddrPort(request(0, opts.Network, opts.HostKey), netip.AddrPortFrom(local, uint16(group.Port)))
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, maxResponse+1)
	n, source, err := client.ReadFromUDPAddrPort(b)
	if err != nil {
		t.Fatal(err)
	}
	if !target(b[:n], 0, opts.Network, opts.HostKey) {
		t.Fatal("wrong hint")
	}
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	// There is no requested destination in this frame: only a fresh nonce.
	_, err = client.WriteToUDPAddrPort(append(request(1, opts.Network, opts.HostKey), nonce[:]...), source)
	if err != nil {
		t.Fatal(err)
	}
	n, from, err := client.ReadFromUDPAddrPort(b)
	if err != nil {
		t.Fatal(err)
	}
	proved, err := verify(keywire.Domain{}, opts.Network, opts.HostKey, nonce, from.Addr(), b[:n], prefixes, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if proved.at != netip.AddrPortFrom(local, opts.TCPPort) {
		t.Fatal("did not sign actual packet destination", proved.at, local)
	}
	cancelled, stop := context.WithCancel(context.Background())
	timer := time.AfterFunc(30*time.Millisecond, stop)
	defer timer.Stop()
	if _, err := Find(cancelled, keywire.Domain{}, keywire.NetworkID{99}, opts.HostKey); !errors.Is(err, context.Canceled) {
		t.Fatal("lost cancellation", err)
	}
}
