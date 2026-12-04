package api

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// Since marks when a device's current stretch of activity began, so
// turning its Wi-Fi off and on shows which one it is.
func TestSeenSince(t *testing.T) {
	f := newFixture(t)
	ip := netip.MustParseAddr("192.168.1.70")
	mac, _ := net.ParseMAC("68:54:5a:54:01:23")
	t0 := f.now
	since := func() time.Time {
		f.srv.seenMu.Lock()
		defer f.srv.seenMu.Unlock()
		return f.srv.seen[mac.String()].Since
	}
	f.srv.Seen(ip, mac, "", "", "", t0)
	f.srv.Seen(ip, mac, "", "", "", t0.Add(10*time.Minute))
	if !since().Equal(t0) {
		t.Errorf("busy without a break: since = %v, want %v", since(), t0)
	}
	back := t0.Add(40 * time.Minute) // 30 minutes quiet, then back
	f.srv.Seen(ip, mac, "", "", "", back)
	if !since().Equal(back) {
		t.Errorf("back after a break: since = %v, want %v", since(), back)
	}
}
