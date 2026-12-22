package filter

import (
	"net/netip"
	"slices"
	"testing"
)

func TestWithNAT64(t *testing.T) {
	in := []netip.Prefix{
		netip.MustParsePrefix("1.2.3.0/24"),
		netip.MustParsePrefix("203.0.114.7/32"),
		netip.MustParsePrefix("10.0.0.0/8"), // reserved: not mapped
		netip.MustParsePrefix("2001:db8::/32"),
	}
	got := withNAT64(in, WellKnownNAT64)
	want := append(slices.Clone(in),
		netip.MustParsePrefix("64:ff9b::102:300/120"),
		netip.MustParsePrefix("64:ff9b::cb00:7207/128"),
	)
	if !slices.Equal(got, want) {
		t.Errorf("withNAT64 = %v, want %v", got, want)
	}
	if got := withNAT64(in, netip.Prefix{}); !slices.Equal(got, in) {
		t.Errorf("withNAT64 without a prefix = %v, want %v", got, in)
	}
}

func TestAddrsWithNAT64(t *testing.T) {
	in := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")}
	got := addrsWithNAT64(in, WellKnownNAT64)
	want := append(slices.Clone(in), netip.MustParseAddr("64:ff9b::101:101"))
	if !slices.Equal(got, want) {
		t.Errorf("addrsWithNAT64 = %v, want %v", got, want)
	}
}

// A blocked IPv4 range must also block the same server reached through
// NAT64, and an allowed address must stay allowed both ways.
func TestBuildIntervalsNAT64(t *testing.T) {
	v4, v6 := buildIntervals(withNAT64([]netip.Prefix{netip.MustParsePrefix("1.1.1.0/24")}, WellKnownNAT64))
	allow := addrsWithNAT64([]netip.Addr{netip.MustParseAddr("1.1.1.1")}, WellKnownNAT64)
	excludeAddrs(v4, v6, allow)
	in := func(m map[string]ival, s string) bool {
		a := netip.MustParseAddr(s).AsSlice()
		for _, iv := range m {
			if string(iv.start) <= string(a) && string(a) < string(iv.end) {
				return true
			}
		}
		return false
	}
	for s, want := range map[string]bool{"1.1.1.2": true, "64:ff9b::101:102": true, "1.1.1.1": false, "64:ff9b::101:101": false, "64:ff9b::101:201": false} {
		m := v4
		if netip.MustParseAddr(s).Is6() {
			m = v6
		}
		if got := in(m, s); got != want {
			t.Errorf("%s blocked = %v, want %v", s, got, want)
		}
	}
}

// An IPv4-mapped prefix in a feed is taken as the IPv4 prefix it maps, and
// one too short to map any is left out, rather than crashing.
func TestWithNAT64Mapped(t *testing.T) {
	in := []netip.Prefix{netip.MustParsePrefix("::ffff:8.8.8.0/120"), netip.MustParsePrefix("::ffff:0.0.0.0/90")}
	got := withNAT64(in, WellKnownNAT64)
	want := append(slices.Clone(in), netip.MustParsePrefix("64:ff9b::808:800/120"))
	if !slices.Equal(got, want) {
		t.Errorf("withNAT64 = %v, want %v", got, want)
	}
}
