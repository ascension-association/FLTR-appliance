package api

import (
	"net"
	"net/http"
	"net/netip"
	"testing"
)

// The appliance isn't one of the devices listed.
func TestDevicesLeaveOutAppliance(t *testing.T) {
	f := newFixture(t)
	applianceMAC, _ := net.ParseMAC("02:00:00:00:00:fe")
	phone, _ := net.ParseMAC("02:00:00:00:00:31")
	appliance := netip.MustParseAddr("192.168.1.2")

	// Recorded before the appliance was left out, as from an older release.
	f.srv.Seen(appliance, applianceMAC, "", "", "", f.now)
	f.srv.cfg.Self = func(ip netip.Addr, mac net.HardwareAddr) bool {
		return ip == appliance || mac.String() == applianceMAC.String()
	}
	f.srv.Seen(appliance, nil, "", "", "", f.now)                               // its address
	f.srv.Seen(netip.MustParseAddr("fd00::2"), applianceMAC, "", "", "", f.now) // its MAC
	f.srv.Seen(netip.MustParseAddr("127.0.0.1"), nil, "", "", "", f.now)        // loopback
	f.srv.Seen(netip.MustParseAddr("192.168.1.31"), phone, "", "", "", f.now)

	var ds []Device
	if code := f.do("GET", "/api/v1/devices", "", &ds); code != http.StatusOK {
		t.Fatalf("GET /devices = %d", code)
	}
	if len(ds) != 1 || ds[0].MAC != phone.String() {
		t.Errorf("devices %+v, want only the phone", ds)
	}
}
