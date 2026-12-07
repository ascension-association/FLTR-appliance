package main

import (
	"net/netip"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/conntrack"
	"github.com/ascension-association/FLTR-appliance/internal/v6watch"
)

func TestSteer6Check(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	macs := map[netip.Addr]string{
		netip.MustParseAddr("192.168.31.10"): "02:00:00:00:00:10", // steered
		netip.MustParseAddr("192.168.31.11"): "02:00:00:00:00:11", // around
		netip.MustParseAddr("192.168.31.13"): "02:00:00:00:00:13", // IPv4 only to home
	}
	c := newSteer6Check(nil, func(a netip.Addr) string { return macs[a] }, now)
	conn := func(client, server string) conntrack.Conn {
		return conntrack.Conn{Client: netip.MustParseAddrPort(client), Server: netip.MustParseAddrPort(server)}
	}
	conns := []conntrack.Conn{
		conn("192.168.31.10:5000", "142.250.1.1:443"),
		conn("[2001:db8:1::10]:5000", "[2607:f8b0::1]:443"),
		conn("192.168.31.11:5000", "142.250.1.1:443"),
		conn("192.168.31.13:5000", "192.168.31.1:53"), // to the router, not the internet
		conn("[fe80::12]:5000", "[2607:f8b0::1]:443"), // an address the watch doesn't list
		conn("[2001:db8:1::12]:5000", "[fd00::1]:53"), // to a unique local address, not the internet
	}
	devs := []v6watch.Device{
		{MAC: "02:00:00:00:00:10", Addresses: []netip.Addr{netip.MustParseAddr("2001:db8:1::10")}},
		{MAC: "02:00:00:00:00:11", Addresses: []netip.Addr{netip.MustParseAddr("2001:db8:1::11")}},
		{MAC: "02:00:00:00:00:12", Addresses: []netip.Addr{netip.MustParseAddr("2001:db8:1::12")}}, // not in use
		{MAC: "02:00:00:00:00:13", Addresses: []netip.Addr{netip.MustParseAddr("2001:db8:1::13")}},
	}
	at := func(d time.Duration) []v6watch.Device {
		for i := range devs {
			devs[i].LastSeen = now.Add(d)
		}
		c.saw(conns, now.Add(d))
		return c.check(devs, now.Add(d))
	}

	if got := at(time.Minute); len(got) != 0 {
		t.Errorf("during the grace period: %v", got)
	}
	got := at(steer6Grace)
	if len(got) != 1 || got[0].MAC != "02:00:00:00:00:11" {
		t.Fatalf("around = %v, want only 02:00:00:00:00:11", got)
	}
	if !c.aroundMAC("02:00:00:00:00:11") || c.aroundMAC("02:00:00:00:00:10") {
		t.Errorf("aroundMAC disagrees with check")
	}

	// The device takes the appliance as its router: its IPv6 shows up.
	conns = append(conns, conn("[2001:db8:1::11]:6000", "[2607:f8b0::1]:443"))
	if got := at(steer6Grace + time.Minute); len(got) != 0 {
		t.Errorf("after it was steered: %v", got)
	}

	// Long gone from the IPv6 watch: not judged.
	conns = conns[:1]
	c2 := newSteer6Check(nil, func(a netip.Addr) string { return macs[a] }, now)
	c2.saw([]conntrack.Conn{conn("192.168.31.11:5000", "142.250.1.1:443")}, now.Add(steer6Grace))
	old := []v6watch.Device{{MAC: "02:00:00:00:00:11", LastSeen: now.Add(-time.Hour)}}
	if got := c2.check(old, now.Add(steer6Grace)); len(got) != 0 {
		t.Errorf("a device without a recent IPv6 address: %v", got)
	}
}
