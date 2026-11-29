package portmap

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

var errNoAnswer = errors.New("no answer")

// dialGateway opens a UDP socket from client to the gateway's PCP port. It
// is connected, so the kernel drops datagrams from any other source.
func dialGateway(gateway, client netip.Addr) (*net.UDPConn, error) {
	return net.DialUDP("udp4",
		net.UDPAddrFromAddrPort(netip.AddrPortFrom(client, 0)),
		net.UDPAddrFromAddrPort(netip.AddrPortFrom(gateway, cfg.pcpPort)))
}

// exchange sends req and waits for the first reply accept takes, resending
// until cfg.udpWait has passed. A gateway that refuses the port (ICMP
// unreachable) ends the wait at once with an error.
func exchange(ctx context.Context, conn *net.UDPConn, req []byte, accept func([]byte) bool) error {
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()
	end := time.Now().Add(cfg.udpWait)
	buf := make([]byte, 1100) // the largest PCP message
	for time.Now().Before(end) {
		if _, err := conn.Write(req); err != nil {
			return err
		}
		next := time.Now().Add(cfg.resend)
		if next.After(end) {
			next = end
		}
		if err := conn.SetReadDeadline(next); err != nil {
			return err
		}
		for {
			n, err := conn.Read(buf)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			if err != nil {
				return err
			}
			if accept(buf[:n]) {
				return nil
			}
		}
	}
	return errNoAnswer
}
