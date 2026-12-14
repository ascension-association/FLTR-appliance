package api

import (
	"net"
	"net/netip"
)

// preferIPv4 returns the device's IPv4 address in place of ip, its IPv6
// one, when Config.IPv4ForMAC knows it by the device's MAC address mac:
// parents know devices by their IPv4 addresses, and names given by address
// are given by those. Otherwise it returns ip.
func (s *Server) preferIPv4(ip, mac string) string {
	if isIPv4(ip) || s.cfg.IPv4ForMAC == nil {
		return ip
	}
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return ip
	}
	if v4 := s.cfg.IPv4ForMAC(hw); v4.IsValid() {
		return v4.String()
	}
	return ip
}

func isIPv4(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.Unmap().Is4()
}

// seenIPv4 returns the IPv4 address the device with mac was last seen with
// on the home network, or "": for a device the ARP table has no IPv4
// address for, such as a phone that talks to the appliance over IPv6.
func (s *Server) seenIPv4(mac string) string {
	if mac == "" {
		return ""
	}
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	if d, ok := s.seen[mac]; ok && isIPv4(d.IP) {
		return d.IP
	}
	return ""
}
