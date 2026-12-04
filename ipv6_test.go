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

// With IPv6 steering (network -steer6), only devices that get around it
// are a way around FLTR: none, no warning; one, a warning saying so; and
// when it's steered again, an event taking the warning back.
func TestCheckIPv6Steer6(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	p := newProtection(t.TempDir(), func() time.Time { return now })
	p.setSteer6(true)
	p.set(protSteering)
	none := v6watch.Report{Since: now}
	one := v6watch.Report{Since: now, Devices: []v6watch.Device{{MAC: "02:00:00:00:00:11"}}}

	checkIPv6(p, none, true, now.Add(3*time.Minute), 3*time.Minute)
	if _, evs := p.report(); kinds(evs) != "" {
		t.Fatalf("all steered: events %s", kinds(evs))
	}
	checkIPv6(p, one, true, now.Add(4*time.Minute), 4*time.Minute)
	_, evs := p.report()
	if kinds(evs) != eventIPv6 || !strings.Contains(evs[0].Message, "1 device uses it without going through FLTR") {
		t.Fatalf("one around: events %s %+v", kinds(evs), evs)
	}
	checkIPv6(p, none, true, now.Add(5*time.Minute), 5*time.Minute)
	_, evs = p.report()
	if kinds(evs) != eventIPv6Off+","+eventIPv6 || !strings.Contains(evs[0].Message, "now goes through FLTR") {
		t.Fatalf("steered again: events %s %+v", kinds(evs), evs[0])
	}
	// The router stops offering IPv6: nothing more to say.
	checkIPv6(p, v6watch.Report{}, false, now.Add(time.Hour), time.Hour)
	if _, evs := p.report(); kinds(evs) != eventIPv6Off+","+eventIPv6 {
		t.Fatalf("router stopped: events %s", kinds(evs))
	}
}

func TestSteer6On(t *testing.T) {
	for args, want := range map[string]bool{
		"": true, "-steer6": true, "-steer6=true": true, "-steer6=false": false,
		"-ipv6=false": false, "-ipv6=auto -steer6": true, "-steer6-exempt=02:00:00:00:00:10": true,
	} {
		if got := steer6On(strings.Fields(args)); got != want {
			t.Errorf("steer6On(%q) = %v, want %v", args, got, want)
		}
	}
}

func TestBoolFlag(t *testing.T) {
	for args, want := range map[string]bool{
		"": false, "-steer6": true, "--steer6=true": true, "-steer6=false": false, "-steer6-exempt=02:00:00:00:00:10": false,
	} {
		if got := boolFlag(strings.Fields(args), "steer6"); got != want {
			t.Errorf("boolFlag(%q) = %v, want %v", args, got, want)
		}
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
