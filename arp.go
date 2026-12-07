package main

import (
	"bytes"
	"context"
	"log"
	"net"
	"net/netip"
	"slices"

	"github.com/ascension-association/FLTR-appliance/internal/api"
	"github.com/ascension-association/FLTR-appliance/internal/devinfo"
	"github.com/ascension-association/FLTR-appliance/internal/netinfo"
)

// lookupARP finds the MAC address of an IPv4 neighbor in /proc/net/arp.
// It is a fallback for packets that arrived without a link-layer address.
func lookupARP(ip netip.Addr) net.HardwareAddr { return netinfo.NeighborMAC(ip, "") }

// ipv4ForMAC returns the IPv4 address of the device with mac, from the
// kernel's ARP table, or an invalid address.
var ipv4ForMAC = netinfo.IPv4ForMAC

// clientV4 returns the IPv4 address of the device at client, if client is
// an IPv6 address and the device's IPv4 address is known (by its MAC
// address mac, or else client's), or "".
func clientV4(client, mac string) string {
	ip, err := netip.ParseAddr(client)
	if err != nil || ip.Unmap().Is4() {
		return ""
	}
	hw, _ := net.ParseMAC(mac)
	if hw == nil {
		hw = lookupARP(ip)
	}
	if v4 := ipv4ForMAC(hw); v4.IsValid() {
		return v4.String()
	}
	return ""
}

// isSelf reports whether ip is one of this host's addresses (addrs, its
// addresses on the home network) or mac one of its interfaces' MAC
// addresses (macs).
func isSelf(addrs []netip.Addr, macs []net.HardwareAddr, ip netip.Addr, mac net.HardwareAddr) bool {
	if ip.IsValid() && slices.Contains(addrs, ip) {
		return true
	}
	return len(mac) > 0 && slices.ContainsFunc(macs, func(m net.HardwareAddr) bool { return bytes.Equal(m, mac) })
}

// localMACs returns the MAC addresses of this host's interfaces.
func localMACs() []net.HardwareAddr {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []net.HardwareAddr
	for _, ifi := range ifs {
		if len(ifi.HardwareAddr) > 0 {
			out = append(out, ifi.HardwareAddr)
		}
	}
	return out
}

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

// firstIPv4 returns the first IPv4 address of addrs, or an invalid address.
func firstIPv4(addrs []netip.Addr) netip.Addr {
	for _, a := range addrs {
		if a.Is4() {
			return a
		}
	}
	return netip.Addr{}
}

// uplinkIface returns the interface carrying the IPv4 default route (the
// home network, on an appliance next to the router or in the wire), or "".
func uplinkIface() string {
	for _, r := range netinfo.DefaultRoutes() {
		if r.Gateway.Is4() {
			return r.Iface
		}
	}
	return ""
}

// startDeviceInfo starts learning what devices are, into store: from their
// DHCP requests and their mDNS and SSDP announcements on the home network.
func startDeviceInfo(ctx context.Context, store *devinfo.Store, home *api.HomeNet) {
	go func() {
		if err := store.ListenDHCP(ctx); err != nil {
			log.Printf("devinfo: DHCP: %v (device host names come from mDNS only)", err)
		}
	}()
	l := &devinfo.Listener{
		Store:     store,
		Interface: uplinkIface,
		LookupMAC: lookupARP,
		Self:      func(ip netip.Addr) bool { return slices.Contains(home.Addrs(), ip) },
		Logf:      log.Printf,
	}
	go l.Run(ctx)
}
