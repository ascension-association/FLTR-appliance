package api

import (
	"net/http"
	"testing"

	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

func TestOISDSwitch(t *testing.T) {
	f := newFixture(t)
	var got map[string]bool
	if code := f.do("GET", "/api/v1/oisd", "", &got); code != http.StatusOK || got["big"] {
		t.Fatalf("GET /oisd = %d %v, want 200 small (the default)", code, got)
	}
	for _, big := range []bool{true, false} {
		body := `{"big": false}`
		if big {
			body = `{"big": true}`
		}
		if code := f.do("PUT", "/api/v1/oisd", body, &got); code != http.StatusOK || got["big"] != big {
			t.Fatalf("PUT %s = %d %v", body, code, got)
		}
		set, err := settings.Load(f.srv.cfg.SettingsPath)
		if err != nil || set.OISDBig != big {
			t.Fatalf("settings after PUT %s: oisd_big = %v, %v", body, set.OISDBig, err)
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
