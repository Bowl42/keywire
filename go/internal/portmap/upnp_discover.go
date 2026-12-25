package portmap

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/openvandra/keywire/go/dialpolicy"
)

// UPnP IGD services that can map ports, most capable first.
const (
	serviceIP2  = "urn:schemas-upnp-org:service:WANIPConnection:2"
	serviceIP1  = "urn:schemas-upnp-org:service:WANIPConnection:1"
	servicePPP1 = "urn:schemas-upnp-org:service:WANPPPConnection:1"
)

var igdServices = []string{serviceIP2, serviceIP1, servicePPP1}

var errTooLarge = errors.New("portmap: UPnP response too large")

// igd is a UPnP connection service on the gateway.
type igd struct {
	control string
	service string
}

// discover finds the gateway's IGD connection service: an SSDP search, then
// its device description.
func discover(ctx context.Context, gateway, client netip.Addr) (igd, error) {
	location, err := search(ctx, gateway, client)
	if err != nil {
		return igd{}, err
	}
	body, err := httpDo(ctx, http.MethodGet, location.String(), nil, nil)
	if err != nil {
		return igd{}, err
	}
	return parseDescription(body, location, gateway)
}

// search multicasts an M-SEARCH for each IGD service and returns the first
// description location the gateway itself answers with.
func search(ctx context.Context, gateway, client netip.Addr) (*url.URL, error) {
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(client, 0)))
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()
	group := net.UDPAddrFromAddrPort(cfg.ssdp)
	for _, st := range igdServices {
		msg := "M-SEARCH * HTTP/1.1\r\nHOST: " + cfg.ssdp.String() + "\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: " + st + "\r\n\r\n"
		if _, err := conn.WriteToUDP([]byte(msg), group); err != nil {
			return nil, err
		}
	}
	if err := conn.SetReadDeadline(time.Now().Add(cfg.ssdpWait)); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, fmt.Errorf("portmap: UPnP: %w", errNoAnswer)
		}
		if from.Addr().Unmap() != gateway {
			continue
		}
		if u := ssdpLocation(buf[:n], gateway); u != nil {
			return u, nil
		}
	}
}

func ssdpLocation(b []byte, gateway netip.Addr) *url.URL {
	res, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b)), nil)
	if err != nil || res.StatusCode != http.StatusOK {
		return nil
	}
	u, err := url.Parse(res.Header.Get("Location"))
	if err != nil || !onGateway(u, gateway) {
		return nil
	}
	return u
}

// onGateway reports whether u is plain HTTP to the gateway's own address,
// so no answer can point requests at another host.
func onGateway(u *url.URL, gateway netip.Addr) bool {
	a, err := netip.ParseAddr(u.Hostname())
	return err == nil && u.Scheme == "http" && a.Unmap() == gateway
}

type xmlDevice struct {
	Services []struct {
		Type    string `xml:"serviceType"`
		Control string `xml:"controlURL"`
	} `xml:"serviceList>service"`
	Devices []xmlDevice `xml:"deviceList>device"`
}

func parseDescription(body []byte, location *url.URL, gateway netip.Addr) (igd, error) {
	var root struct {
		URLBase string    `xml:"URLBase"`
		Device  xmlDevice `xml:"device"`
	}
	if err := xml.Unmarshal(body, &root); err != nil {
		return igd{}, fmt.Errorf("portmap: UPnP description: %w", err)
	}
	base := location
	if root.URLBase != "" {
		u, err := url.Parse(root.URLBase)
		if err != nil {
			return igd{}, fmt.Errorf("portmap: UPnP description: %w", err)
		}
		base = u
	}
	controls := map[string]string{}
	var walk func(d xmlDevice)
	walk = func(d xmlDevice) {
		for _, s := range d.Services {
			if _, ok := controls[s.Type]; !ok {
				controls[s.Type] = s.Control
			}
		}
		for _, c := range d.Devices {
			walk(c)
		}
	}
	walk(root.Device)
	for _, service := range igdServices {
		c, ok := controls[service]
		if !ok {
			continue
		}
		u, err := base.Parse(c)
		if err != nil || !onGateway(u, gateway) {
			return igd{}, errors.New("portmap: UPnP control URL is not on the gateway")
		}
		return igd{control: u.String(), service: service}, nil
	}
	return igd{}, errors.New("portmap: UPnP device has no WAN connection service")
}

var httpClient = &http.Client{
	Transport: &http.Transport{
		Proxy:                  nil,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16 << 10,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// httpDo makes one bounded request and returns its body; a status other
// than 200 is a *statusError carrying the body.
func httpDo(ctx context.Context, method, target string, header http.Header, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, cfg.httpWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	base := *httpClient
	base.Transport = nil
	client, cleanup, err := dialpolicy.HTTPClient(ctx, &base)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	// Preserve the bounded gateway transport when no policy is configured.
	if client.Transport == nil {
		client.Transport = httpClient.Transport
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("portmap: UPnP: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, cfg.maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("portmap: UPnP: %w", err)
	}
	if int64(len(b)) > cfg.maxBody {
		return nil, errTooLarge
	}
	if res.StatusCode != http.StatusOK {
		return nil, &statusError{status: res.StatusCode, body: b}
	}
	return b, nil
}

type statusError struct {
	status int
	body   []byte
}

func (e *statusError) Error() string {
	return fmt.Sprintf("portmap: UPnP status %d", e.status)
}
