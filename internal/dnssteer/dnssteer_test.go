package dnssteer

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/netinfo"
)

var (
	selfMAC   = net.HardwareAddr{2, 0, 0, 0, 0, 0x0f}
	routerMAC = net.HardwareAddr{2, 0, 0, 0, 0, 0x01}
	clientMAC = net.HardwareAddr{2, 0, 0, 0, 0, 0x10}
)

// frame builds an Ethernet frame carrying ICMPv6 msg from src to dst.
func frame(srcMAC net.HardwareAddr, src, dst string, hopLimit byte, msg []byte) []byte {
	f := make([]byte, 14+40)
	copy(f[6:12], srcMAC)
	binary.BigEndian.PutUint16(f[12:14], etherTypeIPv6)
	ip6 := f[14:]
	ip6[0] = 0x60
	binary.BigEndian.PutUint16(ip6[4:6], uint16(len(msg)))
	ip6[6], ip6[7] = 58, hopLimit
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(ip6[8:24], s[:])
	copy(ip6[24:40], d[:])
	return append(f, msg...)
}

// ra builds a router advertisement with an on-link prefix and DNS servers.
func ra(prefix string, prefixLife, dnsLife uint32, dns ...string) []byte {
	m := make([]byte, 16)
	m[0] = typeRA
	if prefix != "" {
		p := netip.MustParsePrefix(prefix)
		o := make([]byte, 32)
		o[0], o[1], o[2], o[3] = optPrefix, 4, byte(p.Bits()), 0x80
		binary.BigEndian.PutUint32(o[4:8], prefixLife)
		a := p.Addr().As16()
		copy(o[16:32], a[:])
		m = append(m, o...)
	}
	if len(dns) > 0 {
		o := make([]byte, 8, 8+16*len(dns))
		o[0], o[1] = optRDNSS, byte(1+2*len(dns))
		binary.BigEndian.PutUint32(o[4:8], dnsLife)
		for _, d := range dns {
			a := netip.MustParseAddr(d).As16()
			o = append(o, a[:]...)
		}
		m = append(m, o...)
	}
	return m
}

func ns(target string) []byte {
	m := make([]byte, 24)
	m[0] = typeNS
	a := netip.MustParseAddr(target).As16()
	copy(m[8:24], a[:])
	return m
}

func TestState(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	s := newState(selfMAC)
	// The router hands out its on-link address, its link-local one, and an
	// off-link (ISP) server.
	s.handle(frame(routerMAC, "fe80::1", "ff02::1", 255,
		ra("2001:db8:1::/64", 3600, 600, "2001:db8:1::1", "fe80::1", "2001:db8:99::53")), now)
	if got := s.targets(now); len(got) != 2 || got[0] != netip.MustParseAddr("2001:db8:1::1") || got[1] != netip.MustParseAddr("fe80::1") {
		t.Fatalf("targets = %v", got)
	}

	for _, tc := range []struct {
		name string
		f    []byte
		want *reply
	}{
		{"client asks", frame(clientMAC, "2001:db8:1::10", "ff02::1:ff00:1", 255, ns("2001:db8:1::1")),
			&reply{dst: netip.MustParseAddr("2001:db8:1::10"), target: netip.MustParseAddr("2001:db8:1::1")}},
		{"client checks it is still there", frame(clientMAC, "fe80::10", "2001:db8:1::1", 255, ns("2001:db8:1::1")),
			&reply{dst: netip.MustParseAddr("fe80::10"), target: netip.MustParseAddr("2001:db8:1::1")}},
		{"link-local server", frame(clientMAC, "fe80::10", "ff02::1:ff00:1", 255, ns("fe80::1")),
			&reply{dst: netip.MustParseAddr("fe80::10"), target: netip.MustParseAddr("fe80::1")}},
		{"duplicate address check", frame(routerMAC, "::", "ff02::1:ff00:1", 255, ns("2001:db8:1::1")), nil},
		{"duplicate address check by another device", frame(clientMAC, "::", "ff02::1:ff00:1", 255, ns("2001:db8:1::1")), nil},
		{"the router asks", frame(routerMAC, "2001:db8:1::1", "ff02::1:ff00:10", 255, ns("2001:db8:1::1")), nil},
		{"off-link server", frame(clientMAC, "2001:db8:1::10", "ff02::1:ff00:53", 255, ns("2001:db8:99::53")), nil},
		{"another address", frame(clientMAC, "2001:db8:1::10", "ff02::1:ff00:7", 255, ns("2001:db8:1::7")), nil},
		{"not from the link", frame(clientMAC, "2001:db8:1::10", "ff02::1:ff00:1", 64, ns("2001:db8:1::1")), nil},
		{"our own", frame(selfMAC, "2001:db8:1::2", "ff02::1:ff00:1", 255, ns("2001:db8:1::1")), nil},
		{"truncated", frame(clientMAC, "2001:db8:1::10", "ff02::1:ff00:1", 255, ns("2001:db8:1::1"))[:14+40+4], nil},
	} {
		got, _ := s.handle(tc.f, now)
		if (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
			t.Errorf("%s: reply = %+v, want %+v", tc.name, got, tc.want)
		}
	}

	// Lifetimes: the DNS servers expire with theirs, and a zero lifetime
	// withdraws them.
	if got := s.targets(now.Add(11 * time.Minute)); len(got) != 0 {
		t.Errorf("after the DNS lifetime: targets = %v", got)
	}
	s.handle(frame(routerMAC, "fe80::1", "ff02::1", 255, ra("", 0, 0, "fe80::1")), now)
	if got := s.targets(now); len(got) != 1 || got[0] != netip.MustParseAddr("2001:db8:1::1") {
		t.Errorf("after withdrawing fe80::1: targets = %v", got)
	}
	// Without the on-link prefix, the global address isn't taken over.
	s.handle(frame(routerMAC, "fe80::1", "ff02::1", 255, ra("2001:db8:1::/64", 0, 0)), now)
	if got := s.targets(now); len(got) != 0 {
		t.Errorf("after the prefix went: targets = %v", got)
	}
}

// raPref builds a router advertisement with preference bits prf (0b01
// high, 0b00 medium) and router lifetime life seconds.
func raPref(prf byte, life uint16) []byte {
	m := ra("", 0, 0)
	m[5] = prf << 3
	binary.BigEndian.PutUint16(m[6:8], life)
	return m
}

func TestRival(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	s := newState(selfMAC)
	// A router at medium preference is no rival: nothing taken over.
	if _, rival := s.handle(frame(routerMAC, "fe80::1", "ff02::1", 255, raPref(0b00, 1800)), now); rival || len(s.targets(now)) != 0 {
		t.Fatalf("medium preference: rival %v, targets %v", rival, s.targets(now))
	}
	// At high preference, its address is taken over, and the advertisement
	// is to be answered.
	if _, rival := s.handle(frame(routerMAC, "fe80::1", "ff02::1", 255, raPref(0b01, 1800)), now); !rival {
		t.Fatal("high preference: not a rival")
	}
	if got := s.targets(now); len(got) != 1 || got[0] != netip.MustParseAddr("fe80::1") {
		t.Fatalf("targets = %v", got)
	}
	r, _ := s.handle(frame(clientMAC, "fe80::10", "ff02::1:ff00:1", 255, ns("fe80::1")), now)
	if r == nil || r.target != netip.MustParseAddr("fe80::1") {
		t.Fatalf("a device asking for the router: reply %+v", r)
	}
	// Never a duplicate address check.
	if r, _ := s.handle(frame(routerMAC, "::", "ff02::1:ff00:1", 255, ns("fe80::1")), now); r != nil {
		t.Fatalf("the router's duplicate address check got a reply")
	}
	// Held for a while even with a short lifetime...
	s.handle(frame(routerMAC, "fe80::1", "ff02::1", 255, raPref(0b01, 60)), now)
	if len(s.targets(now.Add(5*time.Minute))) != 1 {
		t.Error("a short lifetime let the address go too soon")
	}
	// ...and let go when the router stops competing.
	s.handle(frame(routerMAC, "fe80::1", "ff02::1", 255, raPref(0b00, 1800)), now)
	if got := s.targets(now); len(got) != 0 {
		t.Errorf("back at medium preference: targets %v", got)
	}
	s.handle(frame(routerMAC, "fe80::1", "ff02::1", 255, raPref(0b01, 1800)), now)
	s.handle(frame(routerMAC, "fe80::1", "ff02::1", 255, raPref(0b01, 0)), now)
	if got := s.targets(now); len(got) != 0 {
		t.Errorf("router lifetime 0: targets %v", got)
	}
}

func TestAdvertisement(t *testing.T) {
	got := advertisement(netip.MustParseAddr("2001:db8:1::1"), selfMAC, true)
	want := []byte{
		136, 0, 0, 0,
		0xe0, 0, 0, 0, // router, solicited, override
		0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
		2, 1, 2, 0, 0, 0, 0, 0x0f,
	}
	if !bytes.Equal(got, want) {
		t.Errorf("advertisement = % x\nwant            % x", got, want)
	}
	if got := advertisement(netip.MustParseAddr("fe80::1"), routerMAC, false); got[4] != 0xa0 {
		t.Errorf("unsolicited flags = %#x, want 0xa0", got[4])
	}
}

func TestSeed(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	s := newState(selfMAC)
	s.handle(frame(routerMAC, "fe80::1", "ff02::1", 255, ra("2001:db8:1::/64", 3600, 600, "2001:db8:1::1")), now)
	// A device shows itself (here asking for the router); the router doesn't count.
	s.handle(frame(clientMAC, "fe80::10", "ff02::1:ff00:1", 255, ns("2001:db8:1::1")), now)
	s.handle(frame(routerMAC, "fe80::1", "ff02::1:ff00:10", 255, ns("fe80::10")), now)
	other := net.HardwareAddr{2, 0, 0, 0, 0, 0x11}
	devs := s.seedable(now, []netinfo.Neighbor6{
		{IP: netip.MustParseAddr("2001:db8:1::11"), MAC: other},    // known to the kernel
		{IP: netip.MustParseAddr("2001:db8:1::1"), MAC: routerMAC}, // the router: not seeded
	})
	got := map[string]string{}
	for _, d := range devs {
		got[d.mac.String()] = d.addr.String()
	}
	if len(got) != 2 || got[clientMAC.String()] != "fe80::10" || got[other.String()] != "2001:db8:1::11" {
		t.Fatalf("seedable = %v", got)
	}
	// Forgotten an hour after last seen.
	if devs := s.seedable(now.Add(2*time.Hour), nil); len(devs) != 0 {
		t.Errorf("after 2 hours: %v", devs)
	}

	f := nsFrame(selfMAC, clientMAC, netip.MustParseAddr("2001:db8:1::1"), netip.MustParseAddr("fe80::10"))
	if !bytes.Equal(f[0:6], clientMAC) || !bytes.Equal(f[6:12], selfMAC) {
		t.Errorf("Ethernet addresses % x", f[:12])
	}
	ip6, msg := f[14:54], f[54:]
	if ip6[6] != 58 || ip6[7] != 255 || netip.AddrFrom16([16]byte(ip6[8:24])).String() != "2001:db8:1::1" ||
		netip.AddrFrom16([16]byte(ip6[24:40])).String() != "fe80::10" {
		t.Errorf("IPv6 header % x", ip6)
	}
	if msg[0] != typeNS || netip.AddrFrom16([16]byte(msg[8:24])).String() != "fe80::10" ||
		msg[24] != optSLLA || !bytes.Equal(msg[26:32], selfMAC) {
		t.Errorf("solicitation % x", msg)
	}
	// A correct checksum sums to zero over the message as sent.
	if c := icmpv6Checksum([16]byte(ip6[8:24]), [16]byte(ip6[24:40]), msg); c != 0 {
		t.Errorf("checksum doesn't verify: %#x", c)
	}
}

// Advertisements can't grow what's remembered past its bound, or keep an
// entry longer than maxLearned.
func TestRememberBounds(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	m := map[int]time.Time{}
	for i := range 100 {
		remember(m, i, now, now.Add(time.Duration(i+1)*time.Minute), maxDNS)
	}
	if len(m) != maxDNS {
		t.Fatalf("%d remembered, want %d", len(m), maxDNS)
	}
	if _, ok := m[0]; ok {
		t.Error("kept the entry ending soonest")
	}
	remember(m, 1000, now, now.Add(10*365*24*time.Hour), maxDNS)
	if got := m[1000].Sub(now); got != maxLearned {
		t.Errorf("remembered for %s, want %s", got, maxLearned)
	}
}
