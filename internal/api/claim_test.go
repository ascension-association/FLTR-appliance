package api

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// "This is mine": an unassigned device asks, from FLTR's page, to be one
// person's; once a parent allows it, it's theirs by MAC address.
func TestClaimDevice(t *testing.T) {
	f := newPageFixture(t)
	const laptopIP, laptopMAC = "192.168.1.60", "68:54:5a:54:01:23"
	lookup := f.srv.cfg.LookupMAC
	f.srv.cfg.LookupMAC = func(ip netip.Addr) net.HardwareAddr {
		if ip.String() == laptopIP {
			m, _ := net.ParseMAC(laptopMAC)
			return m
		}
		return lookup(ip)
	}
	// People set up in the app: only they can be picked.
	f.do("PUT", "/api/v1/users/ben", `{"allowance_seconds":3600,"devices":[]}`, nil)
	f.do("PUT", "/api/v1/users/carol", `{"allowance_seconds":3600,"devices":[{"type":"mac","value":"`+laptopMAC+`"}]}`, nil)
	f.do("PUT", "/api/v1/users/carol", `{"allowance_seconds":3600,"devices":[]}`, nil)

	if _, body := f.get(laptopIP, "my.fltr.us", ""); !strings.Contains(body, "Is this your device?") || !strings.Contains(body, `<option value="ben">Ben</option>`) {
		t.Fatalf("an unassigned device isn't offered \"This is mine\": %s", body)
	}
	if _, body := f.get(alicePhoneIP, "my.fltr.us", ""); strings.Contains(body, "Is this your device?") {
		t.Error("alice's phone, already hers, is offered \"This is mine\"")
	}

	claim := func(ip, who string) string {
		_, loc := f.post(ip, url.Values{"token": {f.token(ip)}, "kind": {"device"}, "for": {who}}, nil)
		return loc
	}
	if loc := claim(laptopIP, "nobody"); loc != "/?n=bad" {
		t.Errorf("claim for someone not in the app: %s", loc)
	}
	if loc := claim(alicePhoneIP, "ben"); loc != "/?n=assigned" {
		t.Errorf("claim from an assigned device: %s", loc)
	}
	if loc := claim(laptopIP, "ben"); loc != "/?n=sent-device" {
		t.Fatalf("claim: %s", loc)
	}
	if loc := claim(laptopIP, "ben"); loc != "/?n=already" {
		t.Errorf("second claim: %s", loc)
	}
	if _, body := f.get(laptopIP, "my.fltr.us", ""); !strings.Contains(body, "You said this is Ben's: waiting for a parent") {
		t.Errorf("pending claim not shown: %s", body)
	}
	if n := len(f.notified); n == 0 || !strings.Contains(f.notified[n-1], "says it's Ben's") {
		t.Errorf("parent not notified: %v", f.notified)
	}

	var reqs []Request
	f.do("GET", "/api/v1/requests", "", &reqs)
	i := slices.IndexFunc(reqs, func(r Request) bool { return r.Kind == RequestDevice })
	if i < 0 || reqs[i].For != "ben" || reqs[i].MAC != laptopMAC {
		t.Fatalf("requests = %+v", reqs)
	}
	var decided Request
	if code := f.do("POST", "/api/v1/requests/"+reqs[i].ID, `{"decision":"allow"}`, &decided); code != http.StatusOK || decided.Status != StatusAllowed {
		t.Fatalf("allow = %d %+v", code, decided)
	}
	set, _ := settings.Load(f.srv.cfg.SettingsPath)
	if !slices.Contains(set.Users["ben"].Devices, settings.Device{Type: "mac", Value: laptopMAC}) {
		t.Errorf("ben's devices = %+v", set.Users["ben"].Devices)
	}
	if n := len(f.audits); n == 0 || f.audits[n-1].Change != "device_claimed" {
		t.Errorf("not logged: %+v", f.audits)
	}
}
