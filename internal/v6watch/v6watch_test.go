package v6watch

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

var (
	routerMAC = mustMAC("aa:00:00:00:00:01")
	phoneMAC  = mustMAC("02:11:22:33:44:55")
	routerLL  = netip.MustParseAddr("fe80::1")
	phoneLL   = netip.MustParseAddr("fe80::1234")
	phoneGUA  = netip.MustParseAddr("2001:db8:1:2::1234")
	allNodes  = netip.MustParseAddr("ff02::1")
	solicited = netip.MustParseAddr("ff02::1:ff00:1234")
)

func mustMAC(s string) net.HardwareAddr {
	m, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

// frame wraps an ICMPv6 message in IPv6 and Ethernet headers.
func frame(src net.HardwareAddr, from, to netip.Addr, msg []byte) []byte {
	b := make([]byte, 14+40+len(msg))
	copy(b[0:6], []byte{0x33, 0x33, 0, 0, 0, 1})
	copy(b[6:12], src)
	binary.BigEndian.PutUint16(b[12:14], 0x86dd)
	ip := b[14:]
	ip[0] = 6 << 4
	binary.BigEndian.PutUint16(ip[4:6], uint16(len(msg)))
	ip[6], ip[7] = 58, 255
	f, t := from.As16(), to.As16()
	copy(ip[8:24], f[:])
	copy(ip[24:40], t[:])
	copy(ip[40:], msg)
	return b
}

// ra is a router advertisement with a router lifetime, the M flag, and
// prefix information options (each with the A flag and a valid lifetime).
func ra(lifetime uint16, managed bool, prefixes ...string) []byte {
	m := make([]byte, 16)
	m[0] = typeRA
	if managed {
		m[5] = 0x80
	}
	binary.BigEndian.PutUint16(m[6:8], lifetime)
	for _, s := range prefixes {
		p := netip.MustParsePrefix(s)
		o := make([]byte, 32)
		o[0], o[1], o[2], o[3] = 3, 4, byte(p.Bits()), 0xc0
		binary.BigEndian.PutUint32(o[4:8], 86400)
		a := p.Addr().As16()
		copy(o[16:32], a[:])
		m = append(m, o...)
	}
	return m
}

// ns is a neighbor solicitation for target.
func ns(target netip.Addr) []byte {
	m := make([]byte, 24)
	m[0] = typeNS
	t := target.As16()
	copy(m[8:24], t[:])
	return m
}

func TestOfferAndDevices(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	w := New(func() time.Time { return now })
	if _, on := w.Report(); on {
		t.Fatal("offered before any advertisement")
	}

	// The phone checks its new global address before the router is known.
	w.Handle(frame(phoneMAC, netip.IPv6Unspecified(), solicited, ns(phoneGUA)))
	// The router offers a global prefix; a unique local one doesn't count.
	w.Handle(frame(routerMAC, routerLL, allNodes, ra(1800, false, "2001:db8:1:2::/64", "fd00:1::/64")))
	// The router's own solicitation, from a global address: not a device.
	w.Handle(frame(routerMAC, netip.MustParseAddr("2001:db8:1:2::1"), solicited, ns(phoneGUA)))
	// A link-local-only device isn't reported.
	w.Handle(frame(mustMAC("02:00:00:00:00:09"), phoneLL, solicited, ns(routerLL)))

	r, on := w.Report()
	if !on || !r.Since.Equal(now) || r.Router != routerMAC.String() {
		t.Fatalf("report = %+v, on = %v", r, on)
	}
	if len(r.Prefixes) != 1 || r.Prefixes[0] != netip.MustParsePrefix("2001:db8:1:2::/64") {
		t.Errorf("prefixes = %v", r.Prefixes)
	}
	if len(r.Devices) != 1 || r.Devices[0].MAC != phoneMAC.String() || r.Devices[0].Addresses[0] != phoneGUA {
		t.Errorf("devices = %+v", r.Devices)
	}

	// Still offered between advertisements, until the lifetime lapses.
	now = now.Add(29 * time.Minute)
	if _, on := w.Report(); !on {
		t.Error("offer ended before its lifetime")
	}
	now = now.Add(2 * time.Minute)
	if _, on := w.Report(); on {
		t.Error("offer outlived its lifetime")
	}
	// Devices are still reported for a day.
	if r, _ := w.Report(); len(r.Devices) != 1 {
		t.Errorf("devices after the offer = %+v", r.Devices)
	}
	now = now.Add(25 * time.Hour)
	if r, _ := w.Report(); len(r.Devices) != 0 {
		t.Errorf("devices a day later = %+v", r.Devices)
	}
}

func TestWithdrawn(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	w := New(func() time.Time { return now })
	w.Handle(frame(routerMAC, routerLL, allNodes, ra(1800, false, "2001:db8::/64")))
	if _, on := w.Report(); !on {
		t.Fatal("not offered")
	}
	// Router lifetime 0: no default route any more.
	w.Handle(frame(routerMAC, routerLL, allNodes, ra(0, false, "2001:db8::/64")))
	if _, on := w.Report(); on {
		t.Error("still offered after a zero router lifetime")
	}
	// Only a unique local prefix: no way to the internet.
	w.Handle(frame(routerMAC, routerLL, allNodes, ra(1800, false, "fd00::/64")))
	if _, on := w.Report(); on {
		t.Error("offered with only a unique local prefix")
	}
	// DHCPv6 addresses (the M flag) with a default route do count.
	w.Handle(frame(routerMAC, routerLL, allNodes, ra(1800, true)))
	if r, on := w.Report(); !on || !r.DHCPv6 {
		t.Errorf("DHCPv6 offer = %+v, %v", r, on)
	}
}

func TestIgnoresOtherFrames(t *testing.T) {
	w := New(nil)
	w.Handle(nil)
	w.Handle(make([]byte, 20))
	f := frame(routerMAC, routerLL, allNodes, ra(1800, false, "2001:db8::/64"))
	f[14+6] = 17 // UDP, not ICMPv6
	w.Handle(f)
	short := frame(routerMAC, routerLL, allNodes, ra(1800, false, "2001:db8::/64"))
	binary.BigEndian.PutUint16(short[14+4:], 4) // payload length cuts the message
	w.Handle(short)
	if _, on := w.Report(); on {
		t.Error("offered from frames that aren't advertisements")
	}
}

// Advertisements naming many prefixes can't grow the table past
// maxPrefixes, and a prefix whose valid lifetime ends is dropped.
func TestPrefixLimit(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	w := New(func() time.Time { return now })
	for i := range 100 {
		w.Handle(frame(routerMAC, routerLL, allNodes, ra(1800, false, fmt.Sprintf("2001:db8:%x::/64", i))))
	}
	r, _ := w.Report()
	if len(r.Prefixes) != maxPrefixes {
		t.Errorf("%d prefixes kept, want %d", len(r.Prefixes), maxPrefixes)
	}
	now = now.Add(48 * time.Hour) // past the 86400-second valid lifetime
	w.Handle(frame(routerMAC, routerLL, allNodes, ra(1800, false, "2001:db8:ffff::/64")))
	if r, _ := w.Report(); len(r.Prefixes) != 1 {
		t.Errorf("prefixes after the others' lifetime = %v, want only the new one", r.Prefixes)
	}
}
