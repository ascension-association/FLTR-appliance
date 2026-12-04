package api

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"testing"

	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

func TestBlockDevice(t *testing.T) {
	f := newFixture(t)
	gw, _ := net.ParseMAC("aa:bb:cc:00:00:01")
	f.srv.cfg.Gateway = func() (netip.Addr, net.HardwareAddr) { return netip.MustParseAddr("192.168.1.1"), gw }
	phone, _ := net.ParseMAC("aa:bb:cc:00:00:50")
	f.srv.cfg.LookupMAC = func(ip netip.Addr) net.HardwareAddr {
		if ip.String() == "192.168.1.50" { // the phone f.do sends from
			return phone
		}
		return nil
	}

	var got struct {
		MAC     string `json:"mac"`
		Blocked bool   `json:"blocked"`
	}
	// Any spelling of the MAC address; it's kept normalized, once.
	for range 2 {
		if code := f.do("PUT", "/api/v1/blocked/68-54-5A-54-01-23", "", &got); code != http.StatusOK || got.MAC != "68:54:5a:54:01:23" || !got.Blocked {
			t.Fatalf("PUT = %d %+v", code, got)
		}
	}
	set, _ := settings.Load(f.srv.cfg.SettingsPath)
	if !slices.Equal(set.Blocked, []string{"68:54:5a:54:01:23"}) {
		t.Errorf("settings blocked = %v", set.Blocked)
	}
	if b := f.srv.BlockedMACs(); len(b) != 1 || b[0].String() != "68:54:5a:54:01:23" {
		t.Errorf("BlockedMACs = %v", b)
	}
	if !f.srv.isBlocked("68:54:5A:54:01:23") || f.srv.isBlocked("68:54:5a:54:01:24") || f.srv.isBlocked("") {
		t.Error("isBlocked is wrong")
	}
	if n := len(f.audits); n == 0 || f.audits[n-1].Change != "device_blocked" {
		t.Errorf("not logged as a change: %+v", f.audits)
	}

	if code := f.do("DELETE", "/api/v1/blocked/68:54:5a:54:01:23", "", &got); code != http.StatusOK || got.Blocked {
		t.Fatalf("DELETE = %d %+v", code, got)
	}
	if len(f.srv.BlockedMACs()) != 0 {
		t.Error("still blocked after DELETE")
	}

	// Never the router, nor the phone asking.
	for _, mac := range []string{"aa:bb:cc:00:00:01", "aa:bb:cc:00:00:50", "not-a-mac"} {
		if code := f.do("PUT", "/api/v1/blocked/"+mac, "", nil); code != http.StatusBadRequest {
			t.Errorf("PUT %s = %d, want 400", mac, code)
		}
	}
	if len(f.srv.BlockedMACs()) != 0 {
		t.Error("blocked the router or this phone")
	}
}
