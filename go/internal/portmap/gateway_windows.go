package portmap

import (
	"errors"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Gateway returns the IPv4 default gateway with the lowest route metric.
func Gateway() (netip.Addr, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_INET, &table); err != nil {
		return netip.Addr{}, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	var best netip.Addr
	var bestMetric uint32
	for _, row := range table.Rows() {
		if row.DestinationPrefix.PrefixLength != 0 || row.NextHop.Family != windows.AF_INET {
			continue
		}
		sa := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop))
		gw := netip.AddrFrom4(sa.Addr)
		if gw.IsUnspecified() {
			continue
		}
		if !best.IsValid() || row.Metric < bestMetric {
			best, bestMetric = gw, row.Metric
		}
	}
	if !best.IsValid() {
		return netip.Addr{}, errors.New("portmap: no IPv4 default gateway")
	}
	return best, nil
}
