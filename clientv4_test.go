package main

import (
	"net"
	"net/netip"
	"testing"
)

func TestClientV4(t *testing.T) {
	old := ipv4ForMAC
	t.Cleanup(func() { ipv4ForMAC = old })
	ipv4ForMAC = func(mac net.HardwareAddr) netip.Addr {
		if mac.String() == "02:00:00:00:00:31" {
			return netip.MustParseAddr("192.168.1.31")
		}
		return netip.Addr{}
	}
	for _, tc := range []struct{ client, mac, want string }{
		{"fd00::31", "02:00:00:00:00:31", "192.168.1.31"},
		{"fd00::32", "02:00:00:00:00:32", ""},            // IPv4 unknown
		{"192.168.1.31", "02:00:00:00:00:31", ""},        // already IPv4
		{"::ffff:192.168.1.31", "02:00:00:00:00:31", ""}, // IPv4, mapped
		{"", "", ""},
	} {
		if got := clientV4(tc.client, tc.mac); got != tc.want {
			t.Errorf("clientV4(%q, %q) = %q, want %q", tc.client, tc.mac, got, tc.want)
		}
	}
}
