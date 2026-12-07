package api

import (
	"net"
	"net/http"
	"net/netip"
	"os"
	"testing"
	"time"
)

// Devices that use IPv6 too are shown by their IPv4 address.
func TestPreferIPv4(t *testing.T) {
	f := newFixture(t)
	laptop, _ := net.ParseMAC("02:00:00:00:00:30")
	phone, _ := net.ParseMAC("02:00:00:00:00:31")
	tv, _ := net.ParseMAC("02:00:00:00:00:32")
	f.srv.cfg.IPv4ForMAC = func(mac net.HardwareAddr) netip.Addr {
		if mac.String() == phone.String() {
			return netip.MustParseAddr("192.168.1.31")
		}
		return netip.Addr{}
	}
	// Seen by IPv4, then by IPv6: keeps its IPv4 address.
	f.srv.Seen(netip.MustParseAddr("192.168.1.30"), laptop, "", "", "", f.now)
	f.srv.Seen(netip.MustParseAddr("fd00::30"), laptop, "", "", "", f.now.Add(time.Second))
	// Seen only by IPv6: its IPv4 address from the ARP table.
	f.srv.Seen(netip.MustParseAddr("fd00::31"), phone, "", "", "", f.now)
	// IPv6 only, IPv4 unknown: its IPv6 address.
	f.srv.Seen(netip.MustParseAddr("fd00::32"), tv, "", "", "", f.now)

	var ds []Device
	if code := f.do("GET", "/api/v1/devices", "", &ds); code != http.StatusOK {
		t.Fatalf("GET /devices = %d", code)
	}
	got := map[string]string{}
	for _, d := range ds {
		got[d.MAC] = d.IP
	}
	for mac, want := range map[string]string{laptop.String(): "192.168.1.30", phone.String(): "192.168.1.31", tv.String(): "fd00::32"} {
		if got[mac] != want {
			t.Errorf("%s listed at %q, want %s", mac, got[mac], want)
		}
	}

	// Block log entries by IPv6 address get the IPv4 one.
	os.WriteFile(f.srv.cfg.BlockLog, []byte(
		`{"time":"2026-12-07T12:00:00Z","proto":"dns","client":"fd00::31","mac":"02:00:00:00:00:31","reason":"blocklist","host":"bet.example"}`+"\n"+
			`{"time":"2026-12-07T12:00:01Z","proto":"dns","client":"fd00::32","mac":"02:00:00:00:00:32","reason":"blocklist","host":"bet.example"}`+"\n"+
			`{"time":"2026-12-07T12:00:02Z","proto":"dns","client":"192.168.1.30","reason":"blocklist","host":"bet.example"}`+"\n"), 0o644)
	var es []struct {
		Client   string `json:"client"`
		ClientV4 string `json:"client_v4"`
	}
	if code := f.do("GET", "/api/v1/blocks", "", &es); code != http.StatusOK || len(es) != 3 {
		t.Fatalf("GET /blocks = %d, %d entries", code, len(es))
	}
	v4 := map[string]string{}
	for _, e := range es {
		v4[e.Client] = e.ClientV4
	}
	if v4["fd00::31"] != "192.168.1.31" || v4["fd00::32"] != "" || v4["192.168.1.30"] != "" {
		t.Errorf("client_v4 by client: %v", v4)
	}
}
