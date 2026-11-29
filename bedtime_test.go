package main

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/policy"
)

func testBedtimes(t *testing.T) (*bedtimes, *protection, *time.Location) {
	phoenix, _ := time.LoadLocation("America/Phoenix")
	var b policy.Builder
	b.Add("mac", "aa:bb:cc:dd:ee:01", "user=alice")
	b.Add("ip", "192.168.1.30", "user=alice")
	b.Add("ip", "192.168.1.0/24", "user=house") // a range isn't one person's device
	b.Add("mac", "aa:bb:cc:dd:ee:02", "user=bob")
	bt, _ := policy.ParseBedtime("22:00", "05:00")
	b.SetBedtime("alice", bt)
	b.SetBedtime("house", bt)
	p := b.Policy()
	prot := newProtection("", time.Now)
	return newBedtimes(func() *policy.Policy { return p }, func() *time.Location { return phoenix },
		func() map[string]string { return map[string]string{"mac aa:bb:cc:dd:ee:02": "iPad"} }, nil, prot), prot, phoenix
}

func TestBedtimeDevices(t *testing.T) {
	b, _, phoenix := testBedtimes(t)
	mac, _ := net.ParseMAC("aa:bb:cc:dd:ee:01")
	neighbors := map[netip.Addr]net.HardwareAddr{netip.MustParseAddr("192.168.1.10"): mac}

	night := time.Date(2026, 11, 28, 23, 0, 0, 0, phoenix)
	macs, addrs, users := b.devices(night, neighbors)
	if len(macs) != 1 || macs[0].String() != "aa:bb:cc:dd:ee:01" || users["aa:bb:cc:dd:ee:01"] != "alice" {
		t.Errorf("macs = %v, users %v", macs, users)
	}
	got := map[string]bool{}
	for _, a := range addrs {
		got[a.String()] = true
	}
	if len(addrs) != 2 || !got["192.168.1.30"] || !got["192.168.1.10"] {
		t.Errorf("addrs = %v, want alice's ip rule and her phone's current address (not the /24)", addrs)
	}
	// In the afternoon, or for bob (no bedtime), nothing.
	if macs, addrs, _ := b.devices(time.Date(2026, 11, 28, 15, 0, 0, 0, phoenix), neighbors); len(macs)+len(addrs) != 0 {
		t.Errorf("afternoon: %v %v", macs, addrs)
	}
	// 23:00 in Phoenix is 06:00 UTC: still bedtime, by the box's timezone.
	if macs, _, _ := b.devices(night.UTC(), neighbors); len(macs) != 1 {
		t.Error("judged by UTC instead of the box's timezone")
	}
}

func TestNightActivity(t *testing.T) {
	b, prot, phoenix := testBedtimes(t)
	moved := map[[2]string]int64{
		{"bob", "mac aa:bb:cc:dd:ee:02"}:   5 << 20, // busy, no bedtime
		{"alice", "mac aa:bb:cc:dd:ee:01"}: 5 << 20, // has a bedtime: blocked already
		{"", "ip 192.168.1.31"}:            9 << 20, // nobody's (a TV)
	}
	b.busy(time.Date(2026, 11, 28, 20, 0, 0, 0, phoenix), moved) // evening: fine
	b.busy(time.Date(2026, 11, 29, 2, 14, 0, 0, phoenix), moved)
	b.busy(time.Date(2026, 11, 29, 3, 0, 0, 0, phoenix), moved) // same night: once
	_, evs := prot.report()
	if len(evs) != 1 || evs[0].Kind != eventNight || !strings.Contains(evs[0].Message, "Bob's iPad was busy online at 2:14 AM (5 MB") {
		t.Fatalf("events = %+v", evs)
	}
	b.busy(time.Date(2026, 11, 29, 23, 0, 0, 0, phoenix), moved) // the next night
	if _, evs := prot.report(); len(evs) != 2 {
		t.Errorf("the next night wasn't reported: %+v", evs)
	}
}
