package filter

import (
	"maps"
	"net/netip"
	"slices"
	"testing"
)

func mustPrefixes(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func TestBuildIntervalsMerges(t *testing.T) {
	// Overlapping (/24 contains /25), adjacent (two /25s meet), and a /0 that
	// must be skipped.
	// Use public ranges (private ones are intentionally filtered out).
	v4, v6 := buildIntervals(mustPrefixes(
		"1.2.3.0/24", "1.2.3.0/25", // overlap -> one interval
		"1.2.4.0/25", "1.2.4.128/25", // adjacent -> 1.2.4.0/24
		"0.0.0.0/0",     // skipped
		"2001:db8::/48", // v6
	))
	// 1.2.3.0/24 and 1.2.4.0/24 are adjacent too, so all of 1.2.3.0-1.2.4.255
	// collapses to a single interval.
	if len(v4) != 1 {
		t.Errorf("v4 merged to %d intervals, want 1: %v", len(v4), v4)
	}
	if len(v6) != 1 {
		t.Errorf("v6 = %d intervals, want 1", len(v6))
	}
	for _, iv := range v4 {
		s, _ := netip.AddrFromSlice(iv.start)
		e, _ := netip.AddrFromSlice(iv.end)
		if s.String() != "1.2.3.0" || e.String() != "1.2.5.0" {
			t.Errorf("merged v4 = [%s,%s), want [1.2.3.0,1.2.5.0)", s, e)
		}
	}
}

func TestBuildIntervalsSkipsReserved(t *testing.T) {
	// Private/LAN and other reserved ranges (as found in bogon lists) must be
	// dropped so the block set never rejects the LAN itself.
	v4, v6 := buildIntervals(mustPrefixes(
		"192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12",
		"169.254.0.0/16", "127.0.0.0/8", "100.64.0.0/10",
		"8.8.8.8/32",    // public, kept
		"fc00::/7",      // ULA, skipped
		"2001:db8::/48", // documentation is not in reserved list, kept
	))
	if len(v4) != 1 {
		t.Errorf("v4 kept %d, want 1 (only 8.8.8.8): %v", len(v4), v4)
	}
	for _, iv := range v4 {
		s, _ := netip.AddrFromSlice(iv.start)
		if s.String() != "8.8.8.8" {
			t.Errorf("v4 kept start %s, want 8.8.8.8", s)
		}
	}
	if len(v6) != 1 {
		t.Errorf("v6 kept %d, want 1 (fc00::/7 skipped)", len(v6))
	}
}

func TestDiffIvals(t *testing.T) {
	cur, _ := buildIntervals(mustPrefixes("1.0.0.0/24", "1.0.4.0/24", "1.0.8.0/24"))
	want, _ := buildIntervals(mustPrefixes("1.0.4.0/24", "1.0.8.0/24", "1.0.12.0/24"))

	add, del := diffIvals(cur, want)
	if len(add) != 1 || len(del) != 1 {
		t.Fatalf("diff = (+%d,-%d), want (1,1)", len(add), len(del))
	}
	for _, v := range add {
		s, _ := netip.AddrFromSlice(v.start)
		if s.String() != "1.0.12.0" {
			t.Errorf("add start = %s, want 1.0.12.0", s)
		}
	}
	for _, v := range del {
		s, _ := netip.AddrFromSlice(v.start)
		if s.String() != "1.0.0.0" {
			t.Errorf("del start = %s, want 1.0.0.0", s)
		}
	}

	// Identical sets => no changes.
	add, del = diffIvals(want, want)
	if len(add) != 0 || len(del) != 0 {
		t.Errorf("identical diff = (+%d,-%d), want (0,0)", len(add), len(del))
	}
}

func TestCIDRStats(t *testing.T) {
	var b IPBlocker
	b.cur4, b.cur6 = buildIntervals([]netip.Prefix{
		netip.MustParsePrefix("203.0.113.0/24"), // reserved (documentation): skipped
		netip.MustParsePrefix("1.2.3.0/24"),
		netip.MustParsePrefix("1.2.3.128/25"), // inside the /24: merged
		netip.MustParsePrefix("5.6.0.0/16"),
		netip.MustParsePrefix("8.8.8.8/32"),
		netip.MustParsePrefix("2001:db8::/32"),
	})
	r4, r6, a4 := b.CIDRStats()
	if r4 != 3 || r6 != 1 || a4 != 256+65536+1 {
		t.Errorf("CIDRStats = %d, %d, %d; want 3, 1, %d", r4, r6, a4, 256+65536+1)
	}
}

func TestExcludeAddrs(t *testing.T) {
	v4, v6 := buildIntervals(mustPrefixes("1.2.3.0/24", "5.6.7.8/32", "2001:db8::/126"))
	excludeAddrs(v4, v6, []netip.Addr{
		netip.MustParseAddr("1.2.3.0"),   // first address of a range
		netip.MustParseAddr("1.2.3.100"), // middle
		netip.MustParseAddr("5.6.7.8"),   // whole /32
		netip.MustParseAddr("9.9.9.9"),   // not in any range
		netip.MustParseAddr("2001:db8::3"),
	})
	want4, want6 := buildIntervals(mustPrefixes(
		"1.2.3.1/32", "1.2.3.2/31", "1.2.3.4/30", "1.2.3.8/29", "1.2.3.16/28", "1.2.3.32/27", "1.2.3.64/27", "1.2.3.96/30",
		"1.2.3.101/32", "1.2.3.102/31", "1.2.3.104/29", "1.2.3.112/28", "1.2.3.128/25",
		"2001:db8::/127", "2001:db8::2/128",
	))
	if len(v4) != len(want4) || len(v6) != len(want6) {
		t.Fatalf("got %d v4 / %d v6 intervals, want %d / %d", len(v4), len(v6), len(want4), len(want6))
	}
	for k := range want4 {
		if _, ok := v4[k]; !ok {
			t.Errorf("missing v4 interval %x", k)
		}
	}
	for k := range want6 {
		if _, ok := v6[k]; !ok {
			t.Errorf("missing v6 interval %x", k)
		}
	}
}

func TestExcludeRanges(t *testing.T) {
	v4, v6 := buildIntervals(mustPrefixes("1.2.3.4/32", "1.2.4.0/24", "1.2.0.0/23", "9.9.9.9/32", "2001:db8::/126"))
	excludeRanges(v4, v6, mustPrefixes(
		"1.2.3.0/24",      // covers a whole range
		"1.2.4.64/26",     // inside one
		"1.2.1.0/24",      // the end of one
		"7.7.7.0/24",      // in none
		"2001:db8::2/127", // the end of one
	))
	want4, want6 := buildIntervals(mustPrefixes("1.2.0.0/24", "1.2.4.0/26", "1.2.4.128/25", "9.9.9.9/32", "2001:db8::/127"))
	if !slices.Equal(slices.Sorted(maps.Keys(v4)), slices.Sorted(maps.Keys(want4))) {
		t.Errorf("v4 = %x, want %x", slices.Sorted(maps.Keys(v4)), slices.Sorted(maps.Keys(want4)))
	}
	if !slices.Equal(slices.Sorted(maps.Keys(v6)), slices.Sorted(maps.Keys(want6))) {
		t.Errorf("v6 = %x, want %x", slices.Sorted(maps.Keys(v6)), slices.Sorted(maps.Keys(want6)))
	}
}

// Meta servers that FireHOL level 2 listed on December 28, 2026.
func TestMetaNotBlocked(t *testing.T) {
	v4, v6 := buildIntervals(withNAT64(mustPrefixes("157.240.196.199/32", "157.240.196.211/32", "57.144.243.168/32", "157.241.0.1/32"), WellKnownNAT64))
	excludeRanges(v4, v6, withNAT64(DefaultAllowRanges, WellKnownNAT64))
	b := IPBlocker{cur4: v4, cur6: v6}
	for s, want := range map[string]bool{
		"157.240.196.199": false, "157.240.196.211": false, "57.144.243.168": false, "64:ff9b::9df0:c4c7": false,
		"157.241.0.1": true, "64:ff9b::9df1:1": true,
	} {
		if got := b.InRanges(netip.MustParseAddr(s)); got != want {
			t.Errorf("%s blocked = %v, want %v", s, got, want)
		}
	}
}
