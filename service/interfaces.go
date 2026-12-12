package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// Inspect the target host without reading WireGuard configuration or keys.
func gatewayAddresses(wg bool) ([]netip.Addr, error) {
	var addresses []net.Addr
	var err error
	if wg {
		device, lookupErr := net.InterfaceByName("wg0")
		if lookupErr != nil || device.Flags&net.FlagUp == 0 {
			return nil, errors.New("wg0 is missing or down. Start wg-quick@wg0 and check ip address show wg0 before retrying")
		}
		addresses, err = device.Addrs()
	} else {
		addresses, err = net.InterfaceAddrs()
	}
	if err != nil {
		return nil, fmt.Errorf("cannot inspect gateway addresses: %w", err)
	}
	var ips []netip.Addr
	for _, address := range addresses {
		if prefix, err := netip.ParsePrefix(address.String()); err == nil {
			ip := prefix.Addr().Unmap()
			if !wg || ip.IsGlobalUnicast() {
				ips = append(ips, ip)
			}
		}
	}
	if wg && len(ips) == 0 {
		return nil, errors.New("assign a tunnel address to wg0 before deploying WireGuard DNS")
	}
	return ips, nil
}
