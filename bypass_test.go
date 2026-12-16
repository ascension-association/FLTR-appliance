package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/api"
	"github.com/ascension-association/FLTR-appliance/internal/network"
)

func TestBypassWatch(t *testing.T) {
	now := time.Date(2026, 12, 14, 16, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	prot := newProtection("", clock)
	w := newBypassWatch(prot, func() map[string]string {
		return map[string]string{"mac aa:bb:cc:dd:ee:01": "Sam's phone"}
	}, func(client string) (string, string) {
		if client == "192.168.1.10" {
			return "sam", "mac aa:bb:cc:dd:ee:01"
		}
		return "", "ip " + client
	})
	w.now = clock
	vpn := func(client, entry string) network.BlockEvent {
		return network.BlockEvent{Client: client, Host: "api." + entry, Entry: entry, Category: "VPNs & proxies"}
	}
	events := func() int {
		_, evs := prot.report()
		n := 0
		for _, e := range evs {
			if e.Kind == eventBypass {
				n++
			}
		}
		return n
	}

	// The phone's own Private Relay lookups, another category, an allowed
	// lookup, and the same service again: not an attempt.
	for _, ev := range []network.BlockEvent{
		vpn("192.168.1.10", "mask.icloud.com"),
		vpn("192.168.1.10", "mask-h2.icloud.com"),
		{Client: "192.168.1.10", Entry: "casino.example", Category: "Gambling"},
		{Client: "192.168.1.10", Entry: "allowed-vpn.example", Category: "VPNs & proxies", Allowed: true},
		vpn("192.168.1.10", "nordvpn.com"),
		vpn("192.168.1.10", "nordvpn.com"),
	} {
		w.observe(ev)
	}
	if n := events(); n != 0 {
		t.Fatalf("%d bypass events from background lookups", n)
	}

	// Two more services within 10 minutes: an attempt.
	now = now.Add(2 * time.Minute)
	w.observe(vpn("192.168.1.10", "protonvpn.com"))
	now = now.Add(2 * time.Minute)
	w.observe(vpn("192.168.1.10", "windscribe.com"))
	_, evs := prot.report()
	e := evs[len(evs)-1]
	if e.Kind != eventBypass || e.User != "sam" || len(e.Sites) != 3 || e.Devices[0] != "Sam's phone" ||
		!strings.HasPrefix(e.Message, "Sam, on Sam's phone, looked up VPN or proxy services (nordvpn.com, protonvpn.com, windscribe.com)") {
		t.Fatalf("event = %+v", e)
	}

	// More the same day: the same event grows.
	now = now.Add(time.Minute)
	w.observe(vpn("192.168.1.10", "expressvpn.com"))
	if n := events(); n != 1 {
		t.Fatalf("%d bypass events the same day, want 1", n)
	}
	_, evs = prot.report()
	if e := evs[len(evs)-1]; len(e.Sites) != 4 || !strings.Contains(e.Message, "and 1 more") {
		t.Errorf("updated event = %+v", e)
	}

	// Spread out over hours: not an attempt.
	for i, s := range []string{"a.example", "b.example", "c.example"} {
		now = now.Add(time.Duration(i+1) * 15 * time.Minute)
		w.observe(vpn("192.168.1.50", s))
	}
	if n := events(); n != 1 {
		t.Errorf("lookups hours apart raised an event")
	}
}

func TestBypassWatchProxyConnection(t *testing.T) {
	now := time.Date(2026, 12, 14, 16, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	prot := newProtection("", clock)
	w := newBypassWatch(prot, func() map[string]string { return nil }, func(client string) (string, string) {
		return "sam", "mac aa:bb:cc:dd:ee:01"
	})
	w.now = clock
	// One connection to an anonymous proxy is enough.
	w.observe(network.BlockEvent{Client: "192.168.1.10", Host: "5.6.7.8", Category: "VPNs & proxies", Proxy: true, Proto: "udp", Port: 51820})
	_, evs := prot.report()
	i := slices.IndexFunc(evs, func(e api.Event) bool { return e.Kind == eventBypass })
	if i < 0 {
		t.Fatalf("no %s event: %+v", eventBypass, evs)
	}
	if e := evs[i]; e.User != "sam" || !slices.Equal(e.Sites, []string{"5.6.7.8"}) ||
		e.Message != "Sam, on 192.168.1.10, connected to VPN or proxy services (5.6.7.8). FLTR blocked them, as it does for everyone. "+
			"Phones and apps often do this on their own, such as a built-in privacy feature, so it's usually nothing to worry about." {
		t.Errorf("event = %+v", e)
	}
}
