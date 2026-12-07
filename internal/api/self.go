package api

import (
	"net"
	"net/netip"
)

// isSelf reports whether ip or mac is this box's own (see Config.Self).
func (s *Server) isSelf(ip netip.Addr, mac net.HardwareAddr) bool {
	if ip.Unmap().IsLoopback() {
		return true
	}
	return s.cfg.Self != nil && s.cfg.Self(ip.Unmap().WithZone(""), mac)
}

// isSelfDevice is isSelf for a device seen, such as one recorded before
// the box was left out of the list.
func (s *Server) isSelfDevice(d *Device) bool {
	ip, _ := netip.ParseAddr(d.IP)
	mac, _ := net.ParseMAC(d.MAC)
	return s.isSelf(ip, mac)
}
