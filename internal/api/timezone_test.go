package api

import (
	"net/http"
	"path/filepath"
	"testing"

	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

func TestTimeZone(t *testing.T) {
	f := newFixture(t)
	for _, body := range []string{`{}`, `{"timezone": "Mars/Olympus"}`, `{"timezone": "Local"}`, `{"timezone": 5}`} {
		if code := f.do("PUT", "/api/v1/timezone", body, nil); code != http.StatusBadRequest {
			t.Errorf("PUT %s: %d, want 400", body, code)
		}
	}
	if code := f.do("PUT", "/api/v1/timezone", `{"timezone": "America/Denver"}`, nil); code != http.StatusOK || f.tz != "America/Denver" {
		t.Fatalf("PUT: %d, in effect %q", code, f.tz)
	}
	set, _ := settings.Load(filepath.Join(f.dir, "api", "settings.json"))
	if set.TimeZone != "America/Denver" {
		t.Errorf("saved timezone = %q", set.TimeZone)
	}
	// The same again changes nothing, and isn't recorded twice.
	f.do("PUT", "/api/v1/timezone", `{"timezone": "America/Denver"}`, nil)
	if f.do("PUT", "/api/v1/timezone", `{"timezone": ""}`, nil) != http.StatusOK || f.tz != "" {
		t.Fatalf("reset: in effect %q", f.tz)
	}
	var trail []string
	for _, e := range f.audits {
		trail = append(trail, e.Detail)
	}
	want := []string{"timezone changed from the appliance's own to America/Denver", "timezone changed from America/Denver to the appliance's own"}
	if len(trail) != 2 || trail[0] != want[0] || trail[1] != want[1] {
		t.Errorf("audit trail = %q, want %q", trail, want)
	}
}
