package api

import (
	"net/http"
	"testing"

	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

func TestOISDSwitch(t *testing.T) {
	f := newFixture(t)
	var got map[string]bool
	if code := f.do("GET", "/api/v1/oisd", "", &got); code != http.StatusOK || !got["big"] {
		t.Fatalf("GET /oisd = %d %v, want 200 big (the default)", code, got)
	}
	for _, big := range []bool{false, true} {
		body := `{"big": false}`
		if big {
			body = `{"big": true}`
		}
		if code := f.do("PUT", "/api/v1/oisd", body, &got); code != http.StatusOK || got["big"] != big {
			t.Fatalf("PUT %s = %d %v", body, code, got)
		}
		set, err := settings.Load(f.srv.cfg.SettingsPath)
		if err != nil || set.OISDSmall == big {
			t.Fatalf("settings after PUT %s: oisd_small = %v, %v", body, set.OISDSmall, err)
		}
		if code := f.do("GET", "/api/v1/oisd", "", &got); code != http.StatusOK || got["big"] != big {
			t.Fatalf("GET after PUT %s = %d %v", body, code, got)
		}
	}
	for _, bad := range []string{`{}`, `{"big": "yes"}`, `nonsense`} {
		if code := f.do("PUT", "/api/v1/oisd", bad, nil); code != http.StatusBadRequest {
			t.Errorf("PUT %s = %d, want 400", bad, code)
		}
	}
}
