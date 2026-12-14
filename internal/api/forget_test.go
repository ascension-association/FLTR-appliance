package api

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

func TestForgetDevice(t *testing.T) {
	f := newFixture(t)
	guest, _ := net.ParseMAC("aa:bb:cc:00:00:77")
	alice, _ := net.ParseMAC("02:00:00:00:00:01") // alice's, in the rules
	f.srv.Seen(netip.MustParseAddr("192.168.1.77"), guest, "", "", "", f.now)
	f.srv.Seen(netip.MustParseAddr("192.168.1.10"), alice, "", "", "", f.now)
	f.srv.Seen(netip.MustParseAddr("192.168.1.88"), nil, "", "", "", f.now)
	f.do("PUT", "/api/v1/names", `{"type":"mac","value":"aa:bb:cc:00:00:77","name":"Sam's phone"}`, nil)
	f.do("PUT", "/api/v1/names", `{"type":"ip","value":"192.168.1.88","name":"Visitor laptop"}`, nil)

	listed := func() map[string]bool {
		var ds []Device
		f.do("GET", "/api/v1/devices", "", &ds)
		m := map[string]bool{}
		for _, d := range ds {
			m[d.IP] = true
		}
		return m
	}

	if code := f.do("DELETE", "/api/v1/devices/AA-BB-CC-00-00-77", "", nil); code != http.StatusNoContent {
		t.Fatalf("DELETE guest = %d", code)
	}
	if code := f.do("DELETE", "/api/v1/devices/192.168.1.88", "", nil); code != http.StatusNoContent {
		t.Fatalf("DELETE by IP = %d", code)
	}
	if l := listed(); l["192.168.1.77"] || l["192.168.1.88"] || !l["192.168.1.10"] {
		t.Errorf("listed after DELETE: %v", l)
	}
	set, _ := settings.Load(f.srv.cfg.SettingsPath)
	if len(set.Names) != 0 {
		t.Errorf("names kept: %v", set.Names)
	}
	if n := len(f.audits); n < 2 || f.audits[n-2].Detail != "removed Sam's phone (192.168.1.77) from the devices list" {
		t.Errorf("audits = %+v", f.audits)
	}

	// Someone's device, a blocked one, and ones not seen stay.
	if code := f.do("DELETE", "/api/v1/devices/02:00:00:00:00:01", "", nil); code != http.StatusConflict {
		t.Errorf("DELETE alice's = %d, want 409", code)
	}
	f.srv.Seen(netip.MustParseAddr("192.168.1.77"), guest, "", "", "", f.now.Add(time.Minute))
	f.do("PUT", "/api/v1/blocked/aa:bb:cc:00:00:77", "", nil)
	if code := f.do("DELETE", "/api/v1/devices/aa:bb:cc:00:00:77", "", nil); code != http.StatusConflict {
		t.Errorf("DELETE blocked = %d, want 409", code)
	}
	if code := f.do("DELETE", "/api/v1/devices/aa:bb:cc:00:00:99", "", nil); code != http.StatusNotFound {
		t.Errorf("DELETE unknown = %d, want 404", code)
	}
	if code := f.do("DELETE", "/api/v1/devices/nonsense", "", nil); code != http.StatusBadRequest {
		t.Errorf("DELETE nonsense = %d, want 400", code)
	}
}

// TestChangeNamesPhone: a settings change made from a phone calling over
// IPv6 shows the phone's name and IPv4 address, not its IPv6 address.
func TestChangeNamesPhone(t *testing.T) {
	f := newFixture(t)
	phone, _ := net.ParseMAC("aa:bb:cc:00:00:50")
	v6 := netip.MustParseAddr("2001:db8::50")
	f.srv.cfg.LookupMAC = func(ip netip.Addr) net.HardwareAddr {
		if ip == v6 {
			return phone
		}
		return nil
	}
	// The ARP table doesn't have it; the devices seen do.
	f.srv.cfg.IPv4ForMAC = func(net.HardwareAddr) netip.Addr { return netip.Addr{} }
	f.srv.Seen(netip.MustParseAddr("192.168.1.50"), phone, "", "", "", f.now)
	f.do("PUT", "/api/v1/names", `{"type":"mac","value":"aa:bb:cc:00:00:50","name":"Mom's phone"}`, nil)

	r := httptest.NewRequest("PUT", "/api/v1/timezone", nil)
	r.RemoteAddr = "[2001:db8::50]:40000"
	f.srv.audit(r, blocklog.ChangeTimeZone, "", "timezone set to Europe/London")
	if len(f.audits) == 0 {
		t.Fatal("not audited")
	}
	e := f.audits[len(f.audits)-1]
	if e.Client != "2001:db8::50" || e.MAC != "aa:bb:cc:00:00:50" || e.ClientV4 != "192.168.1.50" {
		t.Fatalf("audit = %+v", e)
	}

	w, err := blocklog.Open(f.srv.cfg.BlockLog, 0)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(e)
	e.ClientV4 = "" // written before client_v4 was known
	w.Write(e)
	w.Close()
	var es []map[string]any
	f.do("GET", "/api/v1/blocks", "", &es)
	if len(es) != 2 {
		t.Fatalf("blocks = %v", es)
	}
	for _, e := range es {
		if e["client_name"] != "Mom's phone" || e["client_v4"] != "192.168.1.50" {
			b, _ := json.Marshal(e)
			t.Errorf("entry = %s", b)
		}
	}
}
