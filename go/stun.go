package keywire

import (
	"errors"
	"net"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/webrtc/v4"
)

// STUNPort is the UDP port at which a Relay answers STUN, on the host of
// its URL, so that devices behind NATs learn the addresses they punch.
const STUNPort = 3478

// stunPerSecond bounds the answers a Relay sends a second, so that forged
// senders cannot turn it on others: each is little larger than its request.
const stunPerSecond = 2000

// ServeSTUN answers each binding request on conn with the address it came
// from, until conn is closed.
func ServeSTUN(conn net.PacketConn) error {
	buf := make([]byte, 1500)
	req, res := new(stun.Message), new(stun.Message)
	window, sent := time.Now(), 0
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		addr, ok := from.(*net.UDPAddr)
		if !ok || !stun.IsMessage(buf[:n]) {
			continue
		}
		req.Reset()
		req.Raw = append(req.Raw[:0], buf[:n]...)
		if req.Decode() != nil || req.Type != stun.BindingRequest {
			continue
		}
		if now := time.Now(); now.Sub(window) >= time.Second {
			window, sent = now, 0
		}
		if sent >= stunPerSecond {
			continue
		}
		sent++
		res.Reset()
		if res.Build(stun.NewTransactionIDSetter(req.TransactionID), stun.BindingSuccess,
			&stun.XORMappedAddress{IP: addr.IP, Port: addr.Port}, stun.Fingerprint) != nil {
			continue
		}
		_, _ = conn.WriteTo(res.Raw, from)
	}
}

// stunAddrs are the host:port addresses of the STUN servers of relays, at
// each one's host, and then of others.
func stunAddrs(relays, others []string) []string {
	relays = relays[:min(len(relays), 4)]
	others = others[:min(len(others), 4)]
	var addrs []string
	add := func(addr string) {
		if !slices.Contains(addrs, addr) {
			addrs = append(addrs, addr)
		}
	}
	for _, raw := range relays {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			add(net.JoinHostPort(u.Hostname(), strconv.Itoa(STUNPort)))
		}
	}
	for _, addr := range others {
		if _, _, err := net.SplitHostPort(addr); err == nil {
			add(addr)
		}
	}
	return addrs
}

func stunServers(addrs []string) []webrtc.ICEServer {
	if len(addrs) == 0 {
		return nil
	}
	urls := make([]string, len(addrs))
	for i, addr := range addrs {
		urls[i] = "stun:" + addr
	}
	return []webrtc.ICEServer{{URLs: urls}}
}
