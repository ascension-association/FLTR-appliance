package steer

import (
	"net/netip"
	"testing"
)

func TestParseExclusions(t *testing.T) {
	e, err := ParseExclusions(" 192.168.1.3, AA:BB:CC:DD:EE:FF,,aa-bb-cc-dd-ee-01 ")
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("192.168.1.3")
	if !e.Has(ip, nil) || !e.Has(netip.Addr{}, mustMAC("aa:bb:cc:dd:ee:ff")) || !e.Has(netip.Addr{}, mustMAC("aa:bb:cc:dd:ee:01")) {
		t.Error("listed device not excluded")
	}
	if e.Has(netip.MustParseAddr("192.168.1.4"), mustMAC("aa:bb:cc:dd:ee:02")) || e.Len() != 3 {
		t.Errorf("Len = %d, or an unlisted device is excluded", e.Len())
	}
	if !e.Has(netip.AddrFrom16(ip.As16()), nil) {
		t.Error("IPv4-mapped address not matched")
	}
	for _, bad := range []string{"nope", "192.168.1.300", "aa:bb:cc:dd:ee:ff:00:11"} {
		if _, err := ParseExclusions(bad); err == nil {
			t.Errorf("ParseExclusions(%q) accepted", bad)
		}
	}
	var none *Exclusions
	if none.Has(ip, nil) || none.Len() != 0 {
		t.Error("nil Exclusions excludes")
	}
	m := none.Merge(e)
	o, _ := ParseExclusions("192.168.1.9")
	m = m.Merge(o)
	if m.Len() != 4 || !m.Has(netip.MustParseAddr("192.168.1.9"), nil) || !m.Has(netip.Addr{}, mustMAC("aa:bb:cc:dd:ee:ff")) {
		t.Errorf("Merge: %d entries", m.Len())
	}
}
