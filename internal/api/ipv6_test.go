package api

import (
	"net/http"
	"testing"

	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

func TestIPv6Switch(t *testing.T) {
	f := newFixture(t)
	var got map[string]bool
	if code := f.do("GET", "/api/v1/ipv6", "", &got); code != http.StatusOK || !got["blocked"] {
		t.Fatalf("GET /ipv6 = %d %v, want 200 blocked (the default)", code, got)
	}
	for _, blocked := range []bool{false, true} {
		body := `{"blocked": false}`
		if blocked {
			body = `{"blocked": true}`
		}
		if code := f.do("PUT", "/api/v1/ipv6", body, &got); code != http.StatusOK || got["blocked"] != blocked {
			t.Fatalf("PUT %s = %d %v", body, code, got)
		}
		set, err := settings.Load(f.srv.cfg.SettingsPath)
		if err != nil || set.IPv6Blocked() != blocked || set.AllowIPv6 == blocked {
			t.Fatalf("settings after PUT %s: allow_ipv6 = %v, %v", body, set.AllowIPv6, err)
		}
		if code := f.do("GET", "/api/v1/ipv6", "", &got); code != http.StatusOK || got["blocked"] != blocked {
			t.Fatalf("GET after PUT %s = %d %v", body, code, got)
		}
	}
	for _, bad := range []string{`{}`, `{"blocked": "yes"}`, `nonsense`} {
		if code := f.do("PUT", "/api/v1/ipv6", bad, nil); code != http.StatusBadRequest {
			t.Errorf("PUT %s = %d, want 400", bad, code)
		}
	}
}
