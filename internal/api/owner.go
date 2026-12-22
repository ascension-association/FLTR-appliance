package api

import (
	"bytes"
	"net"
	"net/netip"
)

// Addresses change hands: a phone that leaves frees its address for the
// next device that joins. The devices seen (s.seen) keep the address each
// was last seen with, so an old record can still name an address another
// device has now. What a device is allowed (sites allowed for it, a
// guest's sign-in) must follow the device, not the address, so these
// decide who holds an address now.

// currentIPsLocked returns each device's address, by MAC address: the one
// it was last seen with, unless a device seen with that address since
// holds it now. s.seenMu is held.
func (s *Server) currentIPsLocked() map[string]string {
	type claim struct {
		mac  string
		last int64
	}
	latest := map[string]claim{} // IP -> the device seen with it last
	for _, d := range s.seen {
		if d.MAC == "" || d.IP == "" {
			continue
		}
		t := d.LastSeen.UnixNano()
		if c, ok := latest[d.IP]; !ok || t > c.last || (t == c.last && d.MAC < c.mac) {
			latest[d.IP] = claim{d.MAC, t}
		}
	}
	out := make(map[string]string, len(latest))
	for ip, c := range latest {
		out[c.mac] = ip
	}
	return out
}

// currentIPs is currentIPsLocked, taking s.seenMu.
func (s *Server) currentIPs() map[string]string {
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	return s.currentIPsLocked()
}

// holds reports whether the device with this MAC address may be taken to
// hold ip now: the kernel's neighbor table, which follows the network as
// it is, doesn't give the address to another device. An address it doesn't
// know (an entry that expired) is the last device seen with it.
func (s *Server) holds(mac string, ip netip.Addr) bool {
	if s.cfg.LookupMAC == nil {
		return true
	}
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return false
	}
	now := s.cfg.LookupMAC(ip)
	return now == nil || bytes.Equal(now, hw)
}

// at reports whether the kernel's neighbor table has the device with this
// MAC address at ip now.
func (s *Server) at(mac string, ip netip.Addr) bool {
	if s.cfg.LookupMAC == nil {
		return false
	}
	hw, err := net.ParseMAC(mac)
	return err == nil && bytes.Equal(s.cfg.LookupMAC(ip), hw)
}

// ownerOf returns the device that holds ip now, by MAC address, or ""
// if none is known: the kernel's neighbor table if it knows the address,
// or else the device seen with it last.
func (s *Server) ownerOf(ip netip.Addr) string {
	if s.cfg.LookupMAC != nil {
		if hw := s.cfg.LookupMAC(ip); hw != nil {
			return hw.String()
		}
	}
	want := ip.Unmap().String()
	for mac, a := range s.currentIPs() {
		if a == want {
			return mac
		}
	}
	return ""
}
