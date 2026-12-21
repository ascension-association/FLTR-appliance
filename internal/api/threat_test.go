package api

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

func TestThreatAlertsAPI(t *testing.T) {
	f := newFixture(t)
	var got map[string]bool
	if code := f.do("GET", "/api/v1/threat-alerts", "", &got); code != http.StatusOK || !got["on"] {
		t.Fatalf("GET = %d %v, want on (the default)", code, got)
	}
	if code := f.do("PUT", "/api/v1/threat-alerts", `{"on": false}`, &got); code != http.StatusOK || got["on"] {
		t.Fatalf("PUT off = %d %v", code, got)
	}
	if set, _ := settings.Load(f.srv.cfg.SettingsPath); !set.ThreatAlertsOff {
		t.Error("not saved")
	}
	if code := f.do("PUT", "/api/v1/threat-alerts", `{}`, nil); code != http.StatusBadRequest {
		t.Errorf("PUT {} = %d", code)
	}

	// A smart plug FLTR keeps to its usual sites.
	plug := "aa:bb:cc:dd:ee:20"
	kept := map[string]time.Time{plug: f.now.Add(-time.Hour)}
	var expected []string
	f.srv.cfg.Threat = ThreatHooks{
		Kept: func() map[string]time.Time { return kept },
		Release: func(mac string) bool {
			_, ok := kept[mac]
			delete(kept, mac)
			return ok
		},
		Expect:    func(mac, kind string) { expected = append(expected, mac+" "+kind) },
		RiskKnown: func(r string) bool { return r == "clear_text_password" },
		ExpectRisk: func(mac, risk string, sites []string) {
			expected = append(expected, mac+" "+risk+" "+strings.Join(sites, ","))
		},
		FlowRisks:       func() any { return []map[string]any{{"risk": "clear_text_password", "count": 2}} },
		UploadBaselines: func() map[string]int64 { return map[string]int64{plug: 2_000_000} },
	}
	mac, _ := net.ParseMAC(plug)
	f.srv.Seen(netip.MustParseAddr("192.168.1.20"), mac, "", "", "", f.now)
	var ds []Device
	f.do("GET", "/api/v1/devices", "", &ds)
	if len(ds) != 1 || ds[0].KeptSince == nil || !ds[0].KeptSince.Equal(f.now.Add(-time.Hour)) ||
		ds[0].UploadBaseline == nil || *ds[0].UploadBaseline != 2_000_000 {
		t.Fatalf("devices = %+v", ds)
	}
	if code := f.do("PUT", "/api/v1/devices/AA-BB-CC-DD-EE-20/expected", `{"kind": "many_addresses"}`, nil); code != http.StatusOK ||
		len(expected) != 1 || expected[0] != plug+" many_addresses" {
		t.Errorf("expected: %d %v", code, expected)
	}
	if code := f.do("PUT", "/api/v1/devices/"+plug+"/expected", `{"kind": "large_upload"}`, nil); code != http.StatusOK ||
		len(expected) != 2 || expected[1] != plug+" large_upload" {
		t.Errorf("large_upload expected: %d %v", code, expected)
	}
	if code := f.do("PUT", "/api/v1/devices/"+plug+"/expected", `{"kind": "big_download"}`, nil); code != http.StatusBadRequest {
		t.Errorf("unknown kind: %d", code)
	}
	if code := f.do("PUT", "/api/v1/devices/"+plug+"/expected", `{"kind": "risky_connection", "risk": "clear_text_password", "sites": ["cam.example", " "]}`, nil); code != http.StatusOK ||
		len(expected) != 3 || expected[2] != plug+" clear_text_password cam.example" {
		t.Errorf("risky_connection expected: %d %v", code, expected)
	}
	for _, body := range []string{
		`{"kind": "risky_connection", "risk": "clear_text_password"}`,
		`{"kind": "risky_connection", "risk": "self_signed_certificate", "sites": ["nas.example"]}`,
	} {
		if code := f.do("PUT", "/api/v1/devices/"+plug+"/expected", body, nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d", body, code)
		}
	}
	var fr struct {
		Risks []struct {
			Risk  string `json:"risk"`
			Count int    `json:"count"`
		} `json:"risks"`
	}
	if f.do("GET", "/api/v1/flow-risks", "", &fr); len(fr.Risks) != 1 || fr.Risks[0].Count != 2 {
		t.Errorf("flow-risks = %+v", fr)
	}
	if code := f.do("DELETE", "/api/v1/devices/"+plug+"/kept", "", nil); code != http.StatusOK || len(kept) != 0 {
		t.Errorf("DELETE kept: %d", code)
	}
	if code := f.do("DELETE", "/api/v1/devices/"+plug+"/kept", "", nil); code != http.StatusNotFound {
		t.Errorf("DELETE again: %d", code)
	}
	ds = nil
	if f.do("GET", "/api/v1/devices", "", &ds); ds[0].KeptSince != nil {
		t.Error("still kept")
	}
	n := 0
	for _, a := range f.audits {
		switch a.Change {
		case ChangeThreatAlerts, ChangeAlertExpected, ChangeDeviceRelease:
			n++
		}
	}
	if n != 5 {
		t.Errorf("audits = %+v", f.audits)
	}
}
