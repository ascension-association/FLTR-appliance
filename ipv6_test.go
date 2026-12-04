package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/v6watch"
)

func TestCheckIPv6(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	p := newProtection(dir, func() time.Time { return now })
	on := v6watch.Report{Since: now, Devices: []v6watch.Device{{MAC: "02:00:00:00:00:01"}, {MAC: "02:00:00:00:00:02"}}}

	checkIPv6(p, on, true, now.Add(time.Minute), time.Minute) // not settled yet
	checkIPv6(p, v6watch.Report{}, false, now, time.Minute)   // too soon to say it's off
	if _, evs := p.report(); len(evs) != 0 {
		t.Fatalf("events before settling: %s", kinds(evs))
	}
	checkIPv6(p, on, true, now.Add(3*time.Minute), 3*time.Minute)
	checkIPv6(p, on, true, now.Add(4*time.Minute), 4*time.Minute) // once
	_, evs := p.report()
	if kinds(evs) != eventIPv6 || evs[0].Message == "" || !strings.Contains(evs[0].Message, "2 devices") {
		t.Fatalf("events = %s %+v", kinds(evs), evs)
	}

	// After a restart, the offer isn't heard again at once: no event either way.
	p = newProtection(dir, func() time.Time { return now })
	checkIPv6(p, v6watch.Report{}, false, now, 5*time.Minute)
	checkIPv6(p, on, true, now.Add(10*time.Minute), 10*time.Minute)
	if _, evs := p.report(); kinds(evs) != eventIPv6 {
		t.Fatalf("after restart: %s", kinds(evs))
	}
	// Quiet for long enough: it stopped.
	checkIPv6(p, v6watch.Report{}, false, now.Add(time.Hour), time.Hour)
	checkIPv6(p, v6watch.Report{}, false, now.Add(2*time.Hour), 2*time.Hour)
	if _, evs := p.report(); kinds(evs) != eventIPv6Off+","+eventIPv6 {
		t.Fatalf("after it stopped: %s", kinds(evs))
	}
}

// In bridge mode, IPv6 crosses FLTR and is filtered: no warning, and one
// that was given while steering is taken back.
func TestCheckIPv6Bridge(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	p := newProtection(t.TempDir(), func() time.Time { return now })
	on := v6watch.Report{Since: now, Devices: []v6watch.Device{{MAC: "02:00:00:00:00:01"}}}
	p.set(protBridge)
	checkIPv6(p, on, true, now.Add(3*time.Minute), 3*time.Minute)
	if _, evs := p.report(); kinds(evs) != "" {
		t.Fatalf("bridge mode: events %s", kinds(evs))
	}
	p.set(protSteering)
	checkIPv6(p, on, true, now.Add(4*time.Minute), 4*time.Minute)
	if _, evs := p.report(); !strings.HasPrefix(kinds(evs), eventIPv6+",") {
		t.Fatalf("steering: events %s", kinds(evs))
	}
	p.set(protBridge)
	checkIPv6(p, on, true, now.Add(5*time.Minute), 5*time.Minute)
	checkIPv6(p, on, true, now.Add(6*time.Minute), 6*time.Minute) // once
	_, evs := p.report()
	if !strings.HasPrefix(kinds(evs), eventIPv6Off+","+protBridge+","+eventIPv6) || !strings.Contains(evs[0].Message, "filtered") {
		t.Fatalf("back in bridge mode: events %s %+v", kinds(evs), evs[0])
	}
}

func TestIPv6Allowed(t *testing.T) {
	for args, want := range map[string]bool{
		"": false, "-ipv6": true, "-ipv6=auto": false, "--ipv6=true": true, "-ipv6=false": false, "-ipv6x": false, "-steer=false": false,
	} {
		if got := ipv6Allowed([]string{args}); got != want {
			t.Errorf("ipv6Allowed(%q) = %v, want %v", args, got, want)
		}
	}
}

func TestIPv6Report(t *testing.T) {
	r := ipv6Report(v6watch.Report{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8::/64")},
		Devices:  []v6watch.Device{{MAC: "02:00:00:00:00:01", Addresses: []netip.Addr{netip.MustParseAddr("2001:db8::5")}}},
	})
	if len(r.Prefixes) != 1 || r.Prefixes[0] != "2001:db8::/64" || r.Devices[0].Addresses[0] != "2001:db8::5" {
		t.Errorf("report = %+v", r)
	}
}
