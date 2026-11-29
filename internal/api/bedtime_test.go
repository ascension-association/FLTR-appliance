package api

import (
	"net/http"
	"testing"
	"time"
)

func TestBedtimeAPI(t *testing.T) {
	f := newFixture(t)
	phoenix, _ := time.LoadLocation("America/Phoenix")
	f.srv.cfg.Location = func() *time.Location { return phoenix }
	f.now = time.Date(2026, 11, 28, 23, 0, 0, 0, phoenix)

	var u User
	if code := f.do("PUT", "/api/v1/users/alice/bedtime", `{"from": "22:00", "to": "25:00"}`, nil); code != http.StatusBadRequest {
		t.Errorf("25:00: %d, want 400", code)
	}
	if code := f.do("PUT", "/api/v1/users/alice/bedtime", `{"from": "22:00", "to": "05:00"}`, &u); code != http.StatusOK {
		t.Fatalf("PUT: %d", code)
	}
	if u.Bedtime == nil || u.Bedtime.From != "22:00" || u.Bedtime.To != "05:00" || !u.BedtimeNow || u.BedtimeEnds == nil ||
		!u.BedtimeEnds.Equal(time.Date(2026, 11, 29, 5, 0, 0, 0, phoenix)) {
		t.Fatalf("user = %+v", u)
	}
	// The same again isn't recorded twice.
	f.do("PUT", "/api/v1/users/alice/bedtime", `{"from": "22:00", "to": "05:00"}`, nil)
	f.now = time.Date(2026, 11, 29, 12, 0, 0, 0, phoenix)
	if f.do("GET", "/api/v1/users/alice", "", &u); u.BedtimeNow || u.Bedtime == nil {
		t.Errorf("at noon: %+v", u)
	}
	u = User{}
	if code := f.do("DELETE", "/api/v1/users/alice/bedtime", "", &u); code != http.StatusOK || u.Bedtime != nil {
		t.Errorf("DELETE: %d %+v", code, u)
	}
	if code := f.do("PUT", "/api/v1/users/nobody/bedtime", `{"from": "22:00", "to": "05:00"}`, nil); code != http.StatusNotFound {
		t.Errorf("unknown user: %d", code)
	}
	if len(f.audits) != 2 || f.audits[0].Detail != "bedtime for alice set to 22:00 to 05:00" || f.audits[1].Detail != "bedtime for alice turned off" {
		t.Errorf("audits = %+v", f.audits)
	}
}
