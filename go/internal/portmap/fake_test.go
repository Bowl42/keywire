package portmap

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	loopback = netip.MustParseAddr("127.0.0.1")
	local    = netip.AddrPortFrom(loopback, 40000)
)

// testConfig points every protocol at silent loopback sockets with short
// waits; tests then replace the parts they serve.
func testConfig(t *testing.T) {
	old := cfg
	t.Cleanup(func() { cfg = old })
	cfg.pcpPort = listenUDP(t).LocalAddr().(*net.UDPAddr).AddrPort().Port()
	cfg.ssdp = listenUDP(t).LocalAddr().(*net.UDPAddr).AddrPort()
	cfg.udpWait = 100 * time.Millisecond
	cfg.resend = 40 * time.Millisecond
	cfg.ssdpWait = 200 * time.Millisecond
}

func listenUDP(t *testing.T) *net.UDPConn {
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// udpServer answers each datagram with handle's reply, sent from replyFrom
// when set, and records the requests.
type udpServer struct {
	mu   sync.Mutex
	reqs [][]byte
}

func serveUDP(t *testing.T, replyFrom *net.UDPConn, handle func([]byte) []byte) (*udpServer, uint16) {
	conn := listenUDP(t)
	if replyFrom == nil {
		replyFrom = conn
	}
	s := &udpServer{}
	go func() {
		buf := make([]byte, 1100)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			req := append([]byte(nil), buf[:n]...)
			s.mu.Lock()
			s.reqs = append(s.reqs, req)
			s.mu.Unlock()
			if reply := handle(req); reply != nil {
				_, _ = replyFrom.WriteToUDPAddrPort(reply, from)
			}
		}
	}()
	return s, conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
}

func (s *udpServer) requests() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.reqs...)
}

// pcpServer grants every PCP MAP request the given external address.
func pcpServer(external netip.AddrPort) func([]byte) []byte {
	return func(req []byte) []byte {
		if len(req) != pcpSize || req[0] != pcpVersion {
			return nil
		}
		res := make([]byte, pcpSize)
		res[0], res[1] = pcpVersion, pcpReply|pcpOpMap
		copy(res[4:8], req[4:8])
		copy(res[24:60], req[24:60])
		binary.BigEndian.PutUint16(res[42:44], external.Port())
		ext := external.Addr().As16() // IPv4-mapped for an IPv4 address
		copy(res[44:60], ext[:])
		return res
	}
}

// natpmpServer speaks only NAT-PMP, answering PCP with unsupported version.
func natpmpServer(external netip.AddrPort) func([]byte) []byte {
	return func(req []byte) []byte {
		switch {
		case req[0] != 0:
			return []byte{0, natpmpReply | req[1]&0x7f, 0, 1, 0, 0, 0, 0}
		case len(req) == 2 && req[1] == natpmpOpAddress:
			ip := external.Addr().As4()
			return append([]byte{0, natpmpReply, 0, 0, 0, 0, 0, 1}, ip[:]...)
		case len(req) == 12 && req[1] == natpmpOpUDP:
			res := make([]byte, 16)
			res[1] = natpmpReply | natpmpOpUDP
			copy(res[8:10], req[4:6])
			binary.BigEndian.PutUint16(res[10:12], external.Port())
			copy(res[12:16], req[8:12])
			return res
		}
		return nil
	}
}

// igdServer is a UPnP IGD:1 device on loopback, found through a fake SSDP
// responder. It serves the description document desc and records SOAP
// actions with their bodies.
type igdServer struct {
	mu      sync.Mutex
	actions []string
}

func serveIGD(t *testing.T, external netip.Addr, desc string) *igdServer {
	g := &igdServer{}
	mux := http.NewServeMux()
	mux.HandleFunc("/desc.xml", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, desc)
	})
	mux.HandleFunc("/ctl", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		action := r.Header.Get("SOAPAction")
		g.mu.Lock()
		g.actions = append(g.actions, action+" "+string(body))
		g.mu.Unlock()
		if strings.HasSuffix(action, `#GetExternalIPAddress"`) {
			_, _ = fmt.Fprintf(w, "<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>%s</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>", external)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	location := srv.URL + "/desc.xml"
	_, port := serveUDP(t, nil, func(req []byte) []byte {
		if !strings.HasPrefix(string(req), "M-SEARCH") {
			return nil
		}
		return []byte("HTTP/1.1 200 OK\r\nST: " + serviceIP1 + "\r\nLOCATION: " + location + "\r\n\r\n")
	})
	cfg.ssdp = netip.AddrPortFrom(loopback, port)
	return g
}

func (g *igdServer) calls() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.actions...)
}

const igdDescription = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <device>
  <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
  <deviceList><device>
   <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
   <deviceList><device>
    <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
    <serviceList><service>
     <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
     <controlURL>/ctl</controlURL>
    </service></serviceList>
   </device></deviceList>
  </device></deviceList>
 </device>
</root>`
