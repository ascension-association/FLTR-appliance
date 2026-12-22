package main

import (
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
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
	macs, addrs, users, _ := b.devices(night, neighbors)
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
	if macs, addrs, _, _ := b.devices(time.Date(2026, 11, 28, 15, 0, 0, 0, phoenix), neighbors); len(macs)+len(addrs) != 0 {
		t.Errorf("afternoon: %v %v", macs, addrs)
	}
	// 23:00 in Phoenix is 06:00 UTC: still bedtime, by the appliance's timezone.
	if macs, _, _, _ := b.devices(night.UTC(), neighbors); len(macs) != 1 {
		t.Error("judged by UTC instead of the appliance's timezone")
	}
}

func TestTimeUpCutsInternet(t *testing.T) {
	b, _, phoenix := testBedtimes(t)
	bob, _ := net.ParseMAC("aa:bb:cc:dd:ee:02")
	neighbors := map[netip.Addr]net.HardwareAddr{netip.MustParseAddr("192.168.1.20"): bob}
	afternoon := time.Date(2026, 11, 28, 15, 0, 0, 0, phoenix)
	reason := ""
	b.timeUp = func(user string, _ time.Duration, _ time.Time) string {
		if user == "bob" {
			return reason
		}
		return ""
	}

	// Time left: online as usual.
	if macs, addrs, _, _ := b.devices(afternoon, neighbors); len(macs)+len(addrs) != 0 {
		t.Errorf("time left: cut off %v %v", macs, addrs)
	}
	// Time up, or paused: no internet at all, like bedtime.
	for _, r := range []string{blocklog.ReasonAllowance, blocklog.ReasonPaused} {
		reason = r
		macs, addrs, users, why := b.devices(afternoon, neighbors)
		if len(macs) != 1 || macs[0].String() != bob.String() || users[bob.String()] != "bob" || why["bob"] != r {
			t.Errorf("%s: macs %v, users %v, why %v", r, macs, users, why)
		}
		if len(addrs) != 1 || addrs[0] != netip.MustParseAddr("192.168.1.20") {
			t.Errorf("%s: addrs %v, want bob's current address", r, addrs)
		}
	}
	// Bedtime is the reason while it lasts, whatever the time left.
	mac, _ := net.ParseMAC("aa:bb:cc:dd:ee:01")
	b.timeUp = func(string, time.Duration, time.Time) string { return blocklog.ReasonAllowance }
	_, _, _, why := b.devices(time.Date(2026, 11, 28, 23, 0, 0, 0, phoenix), map[netip.Addr]net.HardwareAddr{netip.MustParseAddr("192.168.1.10"): mac})
	if why["alice"] != blocklog.ReasonBedtime || why["bob"] != blocklog.ReasonAllowance {
		t.Errorf("why = %v", why)
	}
}

func TestNightActivity(t *testing.T) {
	b, prot, phoenix := testBedtimes(t)
	moved := map[[2]string]int64{
		{"bob", "mac aa:bb:cc:dd:ee:02"}:   5 << 20, // busy, no bedtime
		{"bob", "mac aa:bb:cc:dd:ee:03"}:   2 << 20, // his other device, unnamed
		{"alice", "mac aa:bb:cc:dd:ee:01"}: 5 << 20, // has a bedtime: blocked already
		{"", "ip 192.168.1.31"}:            9 << 20, // nobody's (a TV)
	}
	quiet := map[[2]string]int64{{"bob", "mac aa:bb:cc:dd:ee:02"}: 10 << 10}
	b.busy(time.Date(2026, 11, 28, 20, 0, 0, 0, phoenix), moved) // evening: fine
	b.busy(time.Date(2026, 11, 28, 23, 4, 0, 0, phoenix), moved)
	_, evs := prot.report()
	if len(evs) != 1 || evs[0].Kind != eventNight || evs[0].User != "bob" ||
		evs[0].Message != "Bob was online late at night, at 11:04 PM, on iPad." {
		t.Fatalf("events = %+v", evs)
	}
	// Two devices in one minute count once; quiet minutes don't count.
	for m := 5; m < 50; m++ {
		mv := moved
		if m%2 == 0 {
			mv = quiet
		}
		b.busy(time.Date(2026, 11, 28, 23, m, 30, 0, phoenix), mv)
	}
	b.busy(time.Date(2026, 11, 29, 1, 18, 0, 0, phoenix), moved)  // after midnight: the same night
	b.busy(time.Date(2026, 11, 29, 1, 18, 40, 0, phoenix), moved) // the same minute again
	_, evs = prot.report()
	if len(evs) != 1 {
		t.Fatalf("one night, %d events: %+v", len(evs), evs)
	}
	e := evs[0]
	if e.Minutes != 25 || e.Message != "Bob was online late at night for 25 minutes, between 11:04 PM and 1:19 AM, on iPad." {
		t.Errorf("event = %+v", e)
	}
	if e.ID != 1 {
		t.Errorf("updating the event changed its ID to %d", e.ID)
	}
	b.busy(time.Date(2026, 11, 29, 23, 0, 0, 0, phoenix), moved) // the next night
	if _, evs := prot.report(); len(evs) != 2 || evs[0].Minutes != 1 {
		t.Errorf("the next night wasn't its own: %+v", evs)
	}
}

func TestNightActivityRestart(t *testing.T) {
	dir := t.TempDir()
	_, _, phoenix := testBedtimes(t)
	moved := map[[2]string]int64{{"bob", "mac aa:bb:cc:dd:ee:02"}: 5 << 20}
	for i := range 2 { // FLTR restarts between the two minutes
		b, _, _ := testBedtimes(t)
		b.prot = newProtection(dir, time.Now)
		b.busy(time.Date(2026, 11, 29, 2, 10+i, 0, 0, phoenix), moved)
	}
	_, evs := newProtection(dir, time.Now).report()
	if len(evs) != 1 || evs[0].Minutes != 2 {
		t.Errorf("events after a restart = %+v", evs)
	}
}

func TestMinutes(t *testing.T) {
	for n, want := range map[int]string{1: "1 minute", 45: "45 minutes", 60: "1 hour", 80: "1 hour 20 minutes", 121: "2 hours 1 minute"} {
		if got := minutes(n); got != want {
			t.Errorf("minutes(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestNightOf(t *testing.T) {
	for _, c := range []struct {
		h, m  int
		night string
		ok    bool
	}{
		{22, 29, "", false}, {22, 30, "2026-12-14", true}, {23, 59, "2026-12-14", true},
		{0, 0, "2026-12-14", true}, {4, 29, "2026-12-14", true}, {4, 30, "", false}, {12, 0, "", false},
	} {
		day := 14
		if c.h < 12 {
			day = 15
		}
		n, ok := nightOf(time.Date(2026, 12, day, c.h, c.m, 0, 0, time.UTC))
		if n != c.night || ok != c.ok {
			t.Errorf("nightOf(%02d:%02d) = %q, %v; want %q, %v", c.h, c.m, n, ok, c.night, c.ok)
		}
	}
}

// A device held to sign in is cut off at its addresses as well, IPv6 ones
// included, so traffic to it stops too.
func TestWithHeld(t *testing.T) {
	held, _ := net.ParseMAC("aa:bb:cc:00:00:09")
	other, _ := net.ParseMAC("aa:bb:cc:00:00:01")
	neighbors := map[netip.Addr]net.HardwareAddr{
		netip.MustParseAddr("192.168.1.9"):  held,
		netip.MustParseAddr("fd00::9"):      held,
		netip.MustParseAddr("192.168.1.10"): other,
	}
	macs, addrs := withHeld(nil, nil, []net.HardwareAddr{held}, map[string]string{}, neighbors)
	slices.SortFunc(addrs, netip.Addr.Compare)
	if len(macs) != 1 || !slices.Equal(addrs, []netip.Addr{netip.MustParseAddr("192.168.1.9"), netip.MustParseAddr("fd00::9")}) {
		t.Errorf("withHeld = %v, %v", macs, addrs)
	}
}
