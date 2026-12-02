package portmap

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var external = netip.MustParseAddrPort("198.51.100.7:41000")

func TestMapPCPRenewsAndUnmaps(t *testing.T) {
	testConfig(t)
	srv, port := serveUDP(t, nil, pcpServer(external))
	cfg.pcpPort = port
	ctx := context.Background()

	m, err := Map(ctx, loopback, local, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if m.External != external || m.Protocol != ProtocolPCP || time.Until(m.Expires) < 59*time.Minute {
		t.Fatalf("mapping %+v", m)
	}
	if _, err := Map(ctx, loopback, local, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := Unmap(ctx, loopback, m, local); err != nil {
		t.Fatal(err)
	}
	reqs := srv.requests()
	if len(reqs) != 3 {
		t.Fatalf("%d requests", len(reqs))
	}
	if !bytes.Equal(reqs[0][24:36], reqs[1][24:36]) || !bytes.Equal(reqs[0][24:36], reqs[2][24:36]) {
		t.Fatal("renewal or deletion used another nonce")
	}
	if binary.BigEndian.Uint32(reqs[2][4:8]) != 0 {
		t.Fatal("deletion asked for a lifetime")
	}
}

func TestMapFallsBackToNATPMP(t *testing.T) {
	testConfig(t)
	_, port := serveUDP(t, nil, natpmpServer(external))
	cfg.pcpPort = port

	m, err := Map(context.Background(), loopback, local, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if m.External != external || m.Protocol != ProtocolNATPMP {
		t.Fatalf("mapping %+v", m)
	}
}

func TestMapFallsBackToUPnPAndUnmaps(t *testing.T) {
	testConfig(t)
	igd := serveIGD(t, external.Addr(), igdDescription)
	ctx := context.Background()

	start := time.Now()
	m, err := Map(ctx, loopback, local, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if m.External != netip.AddrPortFrom(external.Addr(), local.Port()) || m.Protocol != ProtocolUPnP {
		t.Fatalf("mapping %+v", m)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("fallback took %v", d)
	}
	if err := Unmap(ctx, loopback, m, local); err != nil {
		t.Fatal(err)
	}
	calls := igd.calls()
	if len(calls) != 3 ||
		!strings.Contains(calls[1], "#AddPortMapping") || !strings.Contains(calls[1], "<NewInternalClient>127.0.0.1</NewInternalClient>") ||
		!strings.Contains(calls[2], "#DeletePortMapping") || !strings.Contains(calls[2], "<NewExternalPort>40000</NewExternalPort>") {
		t.Fatalf("calls %q", calls)
	}
}

func TestMapIgnoresAnswersFromAnotherSource(t *testing.T) {
	testConfig(t)
	_, port := serveUDP(t, listenUDP(t), pcpServer(external))
	cfg.pcpPort = port

	if _, err := Map(context.Background(), loopback, local, time.Hour); err == nil {
		t.Fatal("took a mapping answered from another port")
	}
}

func TestMapDoubleNATRemovesMapping(t *testing.T) {
	testConfig(t)
	srv, port := serveUDP(t, nil, pcpServer(netip.MustParseAddrPort("100.64.3.4:41000")))
	cfg.pcpPort = port

	m, err := Map(context.Background(), loopback, local, time.Hour)
	if !errors.Is(err, ErrDoubleNAT) || m.External.Addr() != netip.MustParseAddr("100.64.3.4") {
		t.Fatalf("mapping %+v, error %v", m, err)
	}
	reqs := srv.requests()
	if len(reqs) != 2 || binary.BigEndian.Uint32(reqs[1][4:8]) != 0 {
		t.Fatal("mapping was not removed")
	}
}

// A gateway granting an IPv6 external address to an IPv4 request is in
// error: the mapping is removed, naming that address, without a panic, and
// Map goes on to the other protocols rather than reporting a second NAT.
func TestMapIPv6ExternalRemovesMapping(t *testing.T) {
	testConfig(t)
	external := netip.MustParseAddrPort("[2001:db8::1234]:41000")
	srv, port := serveUDP(t, nil, pcpServer(external))
	cfg.pcpPort = port

	_, err := Map(context.Background(), loopback, local, time.Hour)
	if err == nil || errors.Is(err, ErrDoubleNAT) || !strings.Contains(err.Error(), "to an IPv4 request") {
		t.Fatalf("error %v", err)
	}
	// The PCP requests: the mapping, then its removal (NAT-PMP's follow).
	var pcp [][]byte
	for _, r := range srv.requests() {
		if len(r) == pcpSize && r[0] == pcpVersion {
			pcp = append(pcp, r)
		}
	}
	if len(pcp) != 2 || binary.BigEndian.Uint32(pcp[1][4:8]) != 0 {
		t.Fatal("mapping was not removed")
	}
	if got := netip.AddrFrom16([16]byte(pcp[1][44:60])); got != external.Addr() {
		t.Fatalf("removal named %v, not %v", got, external.Addr())
	}
}

func TestMapRejectsOversizedDescription(t *testing.T) {
	testConfig(t)
	desc := strings.Replace(igdDescription, "<device>", "<device>"+strings.Repeat(" ", int(cfg.maxBody)), 1)
	igd := serveIGD(t, external.Addr(), desc)

	if _, err := Map(context.Background(), loopback, local, time.Hour); !errors.Is(err, errTooLarge) {
		t.Fatalf("error %v", err)
	}
	if len(igd.calls()) != 0 {
		t.Fatal("used a device from an oversized description")
	}
}
