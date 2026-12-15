package api

import (
	"net/http"
	"slices"
	"testing"

	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

func TestSteerExclude(t *testing.T) {
	f := newFixture(t)
	var got map[string][]string
	if code := f.do("GET", "/api/v1/steer-exclude", "", &got); code != http.StatusOK || got["devices"] == nil || len(got["devices"]) != 0 {
		t.Fatalf("GET /steer-exclude = %d %v, want 200 and an empty list", code, got)
	}
	body := `{"devices": [" 192.168.1.3", "AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:ff", "::ffff:192.168.1.4"]}`
	want := []string{"192.168.1.3", "aa:bb:cc:dd:ee:ff", "192.168.1.4"}
	if code := f.do("PUT", "/api/v1/steer-exclude", body, &got); code != http.StatusOK || !slices.Equal(got["devices"], want) {
		t.Fatalf("PUT %s = %d %v, want %v", body, code, got, want)
	}
	set, err := settings.Load(f.srv.cfg.SettingsPath)
	if err != nil || !slices.Equal(set.SteerExclude, want) {
		t.Fatalf("settings: steer_exclude = %v, %v", set.SteerExclude, err)
	}
	// Other settings changes keep it, and the IPv6 switch.
	if code := f.do("PUT", "/api/v1/ipv6", `{"blocked": false}`, nil); code != http.StatusOK {
		t.Fatal("PUT /ipv6 failed")
	}
	if code := f.do("PUT", "/api/v1/users/kid", `{"allowance_seconds": 3600, "devices": []}`, nil); code != http.StatusOK {
		t.Fatalf("PUT /users/kid = %d", code)
	}
	set, _ = settings.Load(f.srv.cfg.SettingsPath)
	if !slices.Equal(set.SteerExclude, want) || !set.AllowIPv6 {
		t.Errorf("after other changes: steer_exclude %v, allow_ipv6 %v", set.SteerExclude, set.AllowIPv6)
	}
	if code := f.do("PUT", "/api/v1/steer-exclude", `{"devices": []}`, &got); code != http.StatusOK || len(got["devices"]) != 0 {
		t.Errorf("clearing = %d %v", code, got)
	}
	for _, bad := range []string{`{}`, `{"devices": ["router"]}`, `{"devices": ["2001:db8::1"]}`, `{"devices": "192.168.1.3"}`, `nonsense`} {
		if code := f.do("PUT", "/api/v1/steer-exclude", bad, nil); code != http.StatusBadRequest {
			t.Errorf("PUT %s = %d, want 400", bad, code)
		}
	}
}
