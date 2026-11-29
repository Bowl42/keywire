package portmap

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// NAT-PMP (RFC 6886) requests: the external address, and a UDP mapping.
const (
	natpmpOpAddress = 0
	natpmpOpUDP     = 1
	natpmpReply     = 0x80
)

func natpmpMap(ctx context.Context, gateway netip.Addr, local netip.AddrPort, lifetime uint32) (Mapping, error) {
	conn, err := dialGateway(gateway, local.Addr())
	if err != nil {
		return Mapping{}, err
	}
	defer func() { _ = conn.Close() }()
	ext, err := natpmpAddress(ctx, conn)
	if err != nil {
		return Mapping{}, err
	}
	if !reachable(ext) {
		return Mapping{External: netip.AddrPortFrom(ext, 0), Protocol: ProtocolNATPMP}, ErrDoubleNAT
	}
	port, granted, err := natpmpCall(ctx, conn, local.Port(), local.Port(), lifetime)
	if err != nil {
		return Mapping{}, err
	}
	if port == 0 || granted == 0 {
		return Mapping{}, errors.New("portmap: NAT-PMP granted no mapping")
	}
	return Mapping{
		External: netip.AddrPortFrom(ext, port),
		Protocol: ProtocolNATPMP,
		Expires:  time.Now().Add(time.Duration(granted) * time.Second),
	}, nil
}

func natpmpUnmap(ctx context.Context, gateway netip.Addr, local netip.AddrPort) error {
	conn, err := dialGateway(gateway, local.Addr())
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_, _, err = natpmpCall(ctx, conn, local.Port(), 0, 0)
	return err
}

func natpmpAddress(ctx context.Context, conn *net.UDPConn) (netip.Addr, error) {
	var code uint16
	var ext netip.Addr
	err := exchange(ctx, conn, []byte{0, natpmpOpAddress}, func(b []byte) bool {
		if len(b) < 12 || b[0] != 0 || b[1] != natpmpReply|natpmpOpAddress {
			return false
		}
		code = binary.BigEndian.Uint16(b[2:4])
		ext = netip.AddrFrom4([4]byte(b[8:12]))
		return true
	})
	if err != nil {
		return netip.Addr{}, fmt.Errorf("portmap: NAT-PMP: %w", err)
	}
	if code != 0 {
		return netip.Addr{}, fmt.Errorf("portmap: NAT-PMP result code %d", code)
	}
	return ext, nil
}

// natpmpCall asks for a UDP mapping of internal; lifetime 0 deletes it.
func natpmpCall(ctx context.Context, conn *net.UDPConn, internal, suggest uint16, lifetime uint32) (uint16, uint32, error) {
	req := make([]byte, 12)
	req[1] = natpmpOpUDP
	binary.BigEndian.PutUint16(req[4:6], internal)
	binary.BigEndian.PutUint16(req[6:8], suggest)
	binary.BigEndian.PutUint32(req[8:12], lifetime)
	var code, port uint16
	var granted uint32
	err := exchange(ctx, conn, req, func(b []byte) bool {
		if len(b) < 16 || b[0] != 0 || b[1] != natpmpReply|natpmpOpUDP || binary.BigEndian.Uint16(b[8:10]) != internal {
			return false
		}
		code = binary.BigEndian.Uint16(b[2:4])
		port = binary.BigEndian.Uint16(b[10:12])
		granted = binary.BigEndian.Uint32(b[12:16])
		return true
	})
	if err != nil {
		return 0, 0, fmt.Errorf("portmap: NAT-PMP: %w", err)
	}
	if code != 0 {
		return 0, 0, fmt.Errorf("portmap: NAT-PMP result code %d", code)
	}
	return port, granted, nil
}
