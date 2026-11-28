package main

import (
	"net"
	"net/netip"

	"github.com/ascension-association/FLTR-appliance/internal/netinfo"
)

// lookupARP finds the MAC address of an IPv4 neighbor in /proc/net/arp.
// It is a fallback for packets that arrived without a link-layer address.
func lookupARP(ip netip.Addr) net.HardwareAddr { return netinfo.NeighborMAC(ip, "") }

// defaultGateway returns the router (the IPv4 default gateway) and its MAC
// address, if the neighbor table has it.
func defaultGateway() (netip.Addr, net.HardwareAddr) {
	for _, r := range netinfo.DefaultRoutes() {
		if r.Gateway.Is4() {
			return r.Gateway, netinfo.NeighborMAC(r.Gateway, r.Iface)
		}
	}
	return netip.Addr{}, nil
}
