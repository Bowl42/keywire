// Package dialpolicy controls outbound TCP connections made by keywire.
package dialpolicy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// Policy runs immediately before each TCP connect with its resolved destination.
// Returning an error refuses that connection. Policies must be safe for concurrent use.
type Policy func(context.Context, netip.AddrPort) error

type contextKey struct{}

// WithPolicy applies p to dials using ctx, including direct, relay and discovery
// requests. Policies compose; nil leaves ctx unchanged. Keep this context on
// subsequent background/reconnect operations to retain the policy.
func WithPolicy(ctx context.Context, p Policy) context.Context {
	if p == nil {
		return ctx
	}
	if previous, _ := ctx.Value(contextKey{}).(Policy); previous != nil {
		next := p
		p = func(ctx context.Context, at netip.AddrPort) error {
			if err := previous(ctx, at); err != nil {
				return err
			}
			return next(ctx, at)
		}
	}
	return context.WithValue(ctx, contextKey{}, p)
}

// Public refuses loopback, private, link-local, CGNAT, unspecified and multicast
// destinations, including IPv4-mapped addresses. allow may grant explicit
// exceptions (for example trusted LAN prefixes); it runs before these checks.
// This is an address filter, not a complete registry of reserved IP ranges.
func Public(allow func(netip.AddrPort) bool) Policy {
	return func(_ context.Context, destination netip.AddrPort) error {
		ip := destination.Addr().Unmap()
		destination = netip.AddrPortFrom(ip, destination.Port())
		if allow != nil && allow(destination) {
			return nil
		}
		if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
			return errors.New("dialpolicy: destination refused")
		}
		return nil
	}
}

// HTTPClient returns a copy that never follows redirects. With a policy, it
// uses a fresh direct transport to prevent proxy resolution or pooled sockets
// bypassing the connect check. Custom transports are rejected in that case;
// they cannot guarantee connect-time enforcement. Call cleanup after use.
func HTTPClient(ctx context.Context, base *http.Client) (*http.Client, func(), error) {
	client := &http.Client{}
	if base != nil {
		*client = *base
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	p, _ := ctx.Value(contextKey{}).(Policy)
	if p == nil {
		return client, func() {}, nil
	}
	if client.Transport != nil {
		return nil, nil, errors.New("dialpolicy: custom HTTP transport cannot enforce policy")
	}
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	dialer.ControlContext = func(ctx context.Context, _, address string, _ syscall.RawConn) error {
		destination, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		return p(ctx, destination)
	}
	transport := &http.Transport{
		DialContext:            dialer.DialContext,
		DisableKeepAlives:      true,
		TLSHandshakeTimeout:    10 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
	}
	client.Transport = transport
	return client, transport.CloseIdleConnections, nil
}
