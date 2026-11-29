package portmap

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"time"
)

const (
	upnpDescription      = "keywire"
	upnpOnlyPermanent    = 725
	upnpInvalidAction    = 401
	upnpOptionalArgument = 602
)

func upnpMap(ctx context.Context, gateway netip.Addr, local netip.AddrPort, lifetime uint32) (Mapping, error) {
	d, err := discover(ctx, gateway, local.Addr())
	if err != nil {
		return Mapping{}, err
	}
	body, err := soapCall(ctx, d, "GetExternalIPAddress")
	if err != nil {
		return Mapping{}, err
	}
	ext, err := netip.ParseAddr(xmlValue(body, "NewExternalIPAddress"))
	if err != nil {
		return Mapping{}, fmt.Errorf("portmap: UPnP external address: %w", err)
	}
	ext = ext.Unmap()
	if !reachable(ext) {
		return Mapping{External: netip.AddrPortFrom(ext, 0), Protocol: ProtocolUPnP}, ErrDoubleNAT
	}
	port, err := upnpAdd(ctx, d, local, lifetime)
	if err != nil {
		return Mapping{}, err
	}
	return Mapping{
		External: netip.AddrPortFrom(ext, port),
		Protocol: ProtocolUPnP,
		Expires:  time.Now().Add(time.Duration(lifetime) * time.Second),
		upnp:     d,
	}, nil
}

// upnpAdd maps the local port, letting an IGD:2 router pick another external
// port when that one is taken.
func upnpAdd(ctx context.Context, d igd, local netip.AddrPort, lifetime uint32) (uint16, error) {
	if d.service == serviceIP2 {
		body, err := soapCall(ctx, d, "AddAnyPortMapping", mappingArgs(local, lifetime)...)
		var se *soapError
		if err == nil {
			port, err := strconv.ParseUint(xmlValue(body, "NewReservedPort"), 10, 16)
			if err != nil || port == 0 {
				return 0, errors.New("portmap: UPnP reserved no port")
			}
			return uint16(port), nil
		}
		if !errors.As(err, &se) || se.code != upnpInvalidAction && se.code != upnpOptionalArgument {
			return 0, err
		}
	}
	_, err := soapCall(ctx, d, "AddPortMapping", mappingArgs(local, lifetime)...)
	var se *soapError
	if errors.As(err, &se) && se.code == upnpOnlyPermanent {
		// Many IGD:1 routers take only permanent leases; renewals and Unmap
		// still keep it in step with the caller.
		_, err = soapCall(ctx, d, "AddPortMapping", mappingArgs(local, 0)...)
	}
	return local.Port(), err
}

func mappingArgs(local netip.AddrPort, lifetime uint32) [][2]string {
	port := strconv.Itoa(int(local.Port()))
	return [][2]string{
		{"NewRemoteHost", ""},
		{"NewExternalPort", port},
		{"NewProtocol", "UDP"},
		{"NewInternalPort", port},
		{"NewInternalClient", local.Addr().String()},
		{"NewEnabled", "1"},
		{"NewPortMappingDescription", upnpDescription},
		{"NewLeaseDuration", strconv.FormatUint(uint64(lifetime), 10)},
	}
}

func upnpUnmap(ctx context.Context, d igd, external uint16) error {
	if d.control == "" {
		return errors.New("portmap: UPnP mapping has no device")
	}
	_, err := soapCall(ctx, d, "DeletePortMapping",
		[2]string{"NewRemoteHost", ""},
		[2]string{"NewExternalPort", strconv.Itoa(int(external))},
		[2]string{"NewProtocol", "UDP"})
	return err
}
