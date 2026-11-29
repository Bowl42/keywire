package keywire

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/pion/stun/v4"
)

const stunResend = 500 * time.Millisecond

// stunClient sends binding requests from one socket and hands each answer
// to the request it answers.
type stunClient struct {
	conn    *net.UDPConn
	mu      sync.Mutex
	waiting map[[stun.TransactionIDSize]byte]chan *stun.Message
}

func newSTUNClient(network string) (*stunClient, error) {
	conn, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, err
	}
	c := &stunClient{conn: conn, waiting: map[[stun.TransactionIDSize]byte]chan *stun.Message{}}
	go c.read()
	return c, nil
}

func (c *stunClient) close() {
	if c != nil {
		_ = c.conn.Close()
	}
}

func (c *stunClient) port() uint16 {
	return c.conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
}

func (c *stunClient) read() {
	buf := make([]byte, 1500)
	for {
		n, err := c.conn.Read(buf)
		if err != nil {
			return
		}
		m := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
		if m.Decode() != nil {
			continue
		}
		c.mu.Lock()
		answer := c.waiting[m.TransactionID]
		c.mu.Unlock()
		select {
		case answer <- m:
		default:
		}
	}
}

// binding returns the address server saw the request come from, and how
// long its answer took.
func (c *stunClient) binding(ctx context.Context, server netip.AddrPort) (netip.AddrPort, time.Duration, error) {
	req, err := stun.Build(stun.TransactionID, stun.BindingRequest, stun.Fingerprint)
	if err != nil {
		return netip.AddrPort{}, 0, err
	}
	answer := make(chan *stun.Message, 1)
	c.mu.Lock()
	c.waiting[req.TransactionID] = answer
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.waiting, req.TransactionID)
		c.mu.Unlock()
	}()
	resend := time.NewTicker(stunResend)
	defer resend.Stop()
	for {
		sent := time.Now()
		if _, err := c.conn.WriteToUDPAddrPort(req.Raw, server); err != nil {
			return netip.AddrPort{}, 0, err
		}
		select {
		case <-ctx.Done():
			return netip.AddrPort{}, 0, ctx.Err()
		case <-resend.C:
		case m := <-answer:
			var seen stun.XORMappedAddress
			if m.Type != stun.BindingSuccess || seen.GetFrom(m) != nil {
				return netip.AddrPort{}, 0, errors.New("keywire: STUN answer without an address")
			}
			addr, ok := netip.AddrFromSlice(seen.IP)
			if !ok {
				return netip.AddrPort{}, 0, errors.New("keywire: STUN answer without an address")
			}
			return netip.AddrPortFrom(addr.Unmap(), uint16(seen.Port)), time.Since(sent), nil
		}
	}
}
