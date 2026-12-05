package dnssteer

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/netinfo"
	"github.com/mdlayher/packet"
)

// Seeding devices' neighbor caches. A device that looks one of the taken
// over addresses up afresh (first use, or after forgetting it) asks the
// whole link, and the router answers before this host can, so the lookup
// it queued meanwhile goes to the router. To spare devices from looking
// the addresses up at all, this host sends each device it knows of a
// neighbor solicitation from each taken over address, carrying this host's
// MAC address: a device creates or updates its cache entry for a
// solicitation's source (RFC 4861 7.2.3), so it already has the address,
// at this host, when it first needs it. The solicitation asks for the
// device's own address, which it must be for the device to take it in; its
// answer comes back to this host, which ignores it.
//
// The kernel won't send from an address that isn't this host's, so these
// are whole Ethernet frames, written to the packet socket.

const (
	// deviceTTL is how long a device is seeded after it was last seen.
	deviceTTL  = time.Hour
	maxDevices = 256
)

// device is a device on the link: one of its IPv6 addresses.
type device struct {
	mac  net.HardwareAddr
	addr netip.Addr
	seen time.Time
}

// sawDevice notes a device's address, from a frame it sent.
func (s *state) sawDevice(mac net.HardwareAddr, addr netip.Addr, now time.Time) {
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || slices.Equal(mac, s.router) {
		return
	}
	if s.devices == nil {
		s.devices = map[string]device{}
	}
	k := mac.String()
	if _, ok := s.devices[k]; !ok && len(s.devices) >= maxDevices {
		return
	}
	// Link-local addresses don't change, so prefer them.
	if d, ok := s.devices[k]; ok && d.addr.IsLinkLocalUnicast() && !addr.IsLinkLocalUnicast() {
		d.seen = now
		s.devices[k] = d
		return
	}
	s.devices[k] = device{mac: slices.Clone(mac), addr: addr, seen: now}
}

// seedable returns the devices to seed at now: those seen lately, and
// neighbors (the kernel's table), but not the router.
func (s *state) seedable(now time.Time, neighbors []netinfo.Neighbor6) []device {
	out := map[string]device{}
	for k, d := range s.devices {
		if now.Sub(d.seen) > deviceTTL {
			delete(s.devices, k)
			continue
		}
		out[k] = d
	}
	for _, n := range neighbors {
		k := n.MAC.String()
		if _, ok := out[k]; ok || slices.Equal(n.MAC, s.router) || slices.Equal(n.MAC, s.self) || n.IP.IsMulticast() {
			continue
		}
		out[k] = device{mac: n.MAC, addr: n.IP, seen: now}
	}
	devs := make([]device, 0, len(out))
	for _, d := range out {
		devs = append(devs, d)
	}
	return devs
}

// nsFrame returns an Ethernet frame carrying a neighbor solicitation from
// src (a taken over address) to dst, a device's address at dstMAC, for dst
// itself, with self as the source link-layer address.
func nsFrame(self, dstMAC net.HardwareAddr, src, dst netip.Addr) []byte {
	icmp := make([]byte, 24, 32)
	icmp[0] = typeNS
	t := dst.As16()
	copy(icmp[8:24], t[:])
	icmp = append(icmp, optSLLA, 1)
	icmp = append(icmp, self...)

	f := make([]byte, 14+40, 14+40+len(icmp))
	copy(f[0:6], dstMAC)
	copy(f[6:12], self)
	binary.BigEndian.PutUint16(f[12:14], etherTypeIPv6)
	ip6 := f[14:]
	ip6[0] = 0x60
	binary.BigEndian.PutUint16(ip6[4:6], uint16(len(icmp)))
	ip6[6], ip6[7] = 58, 255
	sa, da := src.As16(), dst.As16()
	copy(ip6[8:24], sa[:])
	copy(ip6[24:40], da[:])
	binary.BigEndian.PutUint16(icmp[2:4], icmpv6Checksum(sa, da, icmp))
	return append(f, icmp...)
}

// icmpv6Checksum returns the checksum of msg (its checksum field zero),
// over the IPv6 pseudo-header for src and dst.
func icmpv6Checksum(src, dst [16]byte, msg []byte) uint16 {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(src[:])
	add(dst[:])
	var l [8]byte
	binary.BigEndian.PutUint32(l[0:4], uint32(len(msg)))
	l[7] = 58
	add(l[:])
	add(msg)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// seed sends every device the solicitations for targets.
func (s *Steerer) seed(devs []device, targets []netip.Addr) {
	for _, d := range devs {
		for _, a := range targets {
			f := nsFrame(s.ifi.HardwareAddr, d.mac, a, d.addr)
			if _, err := s.pkt.WriteTo(f, &packet.Addr{HardwareAddr: d.mac}); err != nil {
				s.cfg.Logf("dnssteer: seeding %s: %v", d.mac, err)
				return
			}
		}
	}
}
