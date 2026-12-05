package main

import (
	"net/netip"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/conntrack"
)

func TestOneWay(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	home := netip.MustParsePrefix("192.168.31.0/24")
	snatted := map[netip.Addr]int{}
	o := newOneWay(nil, home.Contains, func(netip.Addr) string { return "02:00:00:00:00:10" },
		func(a netip.Addr, d time.Duration) error { snatted[a]++; return nil })
	o.own = func() map[netip.Addr]bool { return nil }
	tcp := func(client string, port uint16, in uint64) conntrack.Conn {
		return conntrack.Conn{Proto: 6, Client: netip.AddrPortFrom(netip.MustParseAddr(client), port),
			Server: netip.MustParseAddrPort("142.250.1.1:443"), BytesOut: 300, BytesIn: in}
	}
	var conns []conntrack.Conn
	for i := range 6 {
		conns = append(conns, tcp("192.168.31.10", uint16(5000+i), 0))    // never a reply
		conns = append(conns, tcp("192.168.31.11", uint16(5000+i), 1000)) // fine
	}
	conns = append(conns, tcp("192.168.31.12", 5000, 0), tcp("192.168.31.12", 5001, 0)) // too few to judge

	if got := o.saw(conns, now); len(got) != 0 {
		t.Fatalf("after one minute: %v", got)
	}
	got := o.saw(conns, now.Add(time.Minute))
	if len(got) != 1 || got[0].IP != netip.MustParseAddr("192.168.31.10") || snatted[got[0].IP] != 1 {
		t.Fatalf("after two minutes: %v (snat %v)", got, snatted)
	}
	// Masqueraded, it gets replies; it stays masqueraded, renewed hourly.
	for i := range conns {
		conns[i].BytesIn = 1000
	}
	if got := o.saw(conns, now.Add(2*time.Minute)); len(got) != 0 || len(o.devices()) != 1 {
		t.Fatalf("after the fix: new %v, devices %v", got, o.devices())
	}
	o.saw(conns, now.Add(time.Hour+2*time.Minute))
	if snatted[netip.MustParseAddr("192.168.31.10")] != 2 {
		t.Errorf("renewals: %v", snatted)
	}
	// Gone for longer than the hold: forgotten.
	o.saw(nil, now.Add(8*time.Hour))
	if len(o.devices()) != 0 {
		t.Errorf("after 8 hours away: %v", o.devices())
	}
	// A minute with a reply resets the count.
	o2 := newOneWay(nil, home.Contains, func(netip.Addr) string { return "" }, func(netip.Addr, time.Duration) error { return nil })
	o2.own = func() map[netip.Addr]bool { return nil }
	bad := conns[:0:0]
	for i := range 6 {
		bad = append(bad, tcp("192.168.31.10", uint16(5000+i), 0))
	}
	o2.saw(bad, now)
	o2.saw(append(bad, tcp("192.168.31.10", 6000, 50)), now.Add(time.Minute))
	if got := o2.saw(bad, now.Add(2*time.Minute)); len(got) != 0 {
		t.Errorf("one-way minutes not in a row: %v", got)
	}
}
