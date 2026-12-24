package main

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestBackgroundName(t *testing.T) {
	for name, want := range map[string]bool{
		"connectivitycheck.gstatic.com.":             true,
		"captive.apple.com":                          true,
		"alt3-mtalk.google.com":                      true,
		"mtalk.google.com":                           true,
		"time.android.com":                           true,
		"2.pool.ntp.org":                             true,
		"1-courier.push.apple.com":                   true,
		"p54-contacts.icloud.com":                    true,
		"r3---sn-abc.gvt1.com":                       true,
		"ocsp.digicert.com":                          true,
		"ocsp.example.org":                           true,
		"chrome.cloudflare-dns.com":                  true, // an encrypted DNS probe
		"my.fltr.us":                                 true,
		"printer.local":                              true,
		"router":                                     true,
		"epdg.epc.mnc260.mcc310.pub.3gppnetwork.org": true, // Wi-Fi calling
		"www.youtube.com":                            false,
		"i.ytimg.com":                                false,
		"www.google.com":                             false, // a search, not a check
		"apps.apple.com":                             false,
		"www.tiktok.com":                             false,
		"notmtalk.google.com.example":                false,
	} {
		if got := backgroundName(name); got != want {
			t.Errorf("backgroundName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestTriedSites(t *testing.T) {
	b, _, _ := testBedtimes(t)
	now := time.Date(2026, 12, 18, 23, 0, 0, 0, time.UTC)
	phone4, phone6 := netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("fd00::10")
	other := netip.MustParseAddr("192.168.1.11")
	neighbors := map[netip.Addr]string{phone4: "aa:bb:cc:dd:ee:01", phone6: "aa:bb:cc:dd:ee:01", other: "aa:bb:cc:dd:ee:02"}

	// Before the resolver reports anything, every try counts.
	if _, tried := b.triedSites("aa:bb:cc:dd:ee:01", neighbors, now); !tried {
		t.Fatal("no lookups reported yet: want every try to count")
	}

	// A phone in a drawer: only background services.
	b.lookedUp(phone4, map[string]int{"connectivitycheck.gstatic.com": 2, "mtalk.google.com": 1, "time.android.com": 1}, now)
	if sites, tried := b.triedSites("aa:bb:cc:dd:ee:01", neighbors, now); tried || len(sites) != 0 {
		t.Fatalf("background only: got %v, %v; want no try", sites, tried)
	}

	// An app refreshing itself: one site.
	b.lookedUp(phone4, map[string]int{"graph.instagram.com": 1}, now)
	if _, tried := b.triedSites("aa:bb:cc:dd:ee:01", neighbors, now); tried {
		t.Fatal("one site: want no try")
	}

	// Opening YouTube, over IPv4 and IPv6: a try, most looked up first.
	b.lookedUp(phone4, map[string]int{"www.youtube.com": 3, "i.ytimg.com": 1}, now.Add(30*time.Second))
	b.lookedUp(phone6, map[string]int{"rr1---sn-x.googlevideo.com": 2, "m.youtube.com": 0}, now.Add(40*time.Second))
	sites, tried := b.triedSites("aa:bb:cc:dd:ee:01", neighbors, now.Add(time.Minute))
	if !tried {
		t.Fatalf("opening YouTube: got %v, want a try", sites)
	}
	if want := []string{"youtube.com", "googlevideo.com", "instagram.com", "ytimg.com"}; !slices.Equal(sites, want) {
		t.Errorf("sites = %v, want %v", sites, want)
	}
	// Another device's lookups aren't this one's.
	if _, tried := b.triedSites("aa:bb:cc:dd:ee:02", neighbors, now.Add(time.Minute)); tried {
		t.Error("the other device looked nothing up: want no try")
	}

	// Lookups older than tryWindow no longer count.
	later := now.Add(time.Minute + tryWindow + time.Second)
	b.forget(later)
	if sites, tried := b.triedSites("aa:bb:cc:dd:ee:01", neighbors, later); tried || len(sites) != 0 {
		t.Errorf("after tryWindow: got %v, %v; want nothing", sites, tried)
	}
}
