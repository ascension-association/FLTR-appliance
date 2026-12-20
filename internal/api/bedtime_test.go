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

// Nights of the week can have their own bedtime, or none; days their own
// allowance.
func TestBedtimeAndAllowanceDays(t *testing.T) {
	f := newFixture(t)
	phoenix, _ := time.LoadLocation("America/Phoenix")
	f.srv.cfg.Location = func() *time.Location { return phoenix }
	f.now = time.Date(2026, 12, 18, 23, 0, 0, 0, phoenix) // a Friday

	var u User
	body := `{"from": "21:00", "to": "06:00", "days": {"fri": {"from": "22:30", "to": "08:00"}, "sat": {"off": true}}}`
	if code := f.do("PUT", "/api/v1/users/alice/bedtime", body, &u); code != http.StatusOK {
		t.Fatalf("PUT: %d", code)
	}
	if u.Bedtime == nil || len(u.Bedtime.Days) != 2 || u.Bedtime.Days["fri"].To != "08:00" || !u.Bedtime.Days["sat"].Off ||
		!u.BedtimeNow || !u.BedtimeEnds.Equal(time.Date(2026, 12, 19, 8, 0, 0, 0, phoenix)) {
		t.Fatalf("user = %+v", u)
	}
	for _, bad := range []string{
		`{"from": "21:00", "to": "06:00", "days": {"funday": {"off": true}}}`,
		`{"from": "21:00", "to": "06:00", "days": {"mon": {"from": "21:00", "to": "21:00"}}}`,
	} {
		if code := f.do("PUT", "/api/v1/users/alice/bedtime", bad, nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", bad, code)
		}
	}
	if len(f.audits) != 1 || f.audits[0].Detail != "bedtime for alice set to 21:00 to 06:00, Fri 22:30 to 08:00, Sat none" {
		t.Errorf("audits = %+v", f.audits)
	}

	// Two hours on weekdays, three at the weekend.
	if code := f.do("PUT", "/api/v1/users/bob", `{"allowance_seconds": 7200, "allowance_days": {"sat": 10800, "sun": 10800}, "devices": [{"type": "mac", "value": "aa:bb:cc:dd:ee:09"}]}`, &u); code != http.StatusOK {
		t.Fatalf("PUT user: %d", code)
	}
	if u.AllowanceSeconds != 7200 || u.AllowanceDays["sat"] != 10800 || u.AllowanceDays["mon"] != 7200 || len(u.AllowanceDays) != 7 {
		t.Errorf("on Friday: %+v", u)
	}
	f.now = f.now.AddDate(0, 0, 1)
	if f.do("GET", "/api/v1/users/bob", "", &u); u.AllowanceSeconds != 10800 {
		t.Errorf("on Saturday: %d seconds, want 10800", u.AllowanceSeconds)
	}
	// An older app leaves the days out: they're kept. {} removes them.
	f.do("PUT", "/api/v1/users/bob", `{"allowance_seconds": 3600, "devices": [{"type": "mac", "value": "aa:bb:cc:dd:ee:09"}]}`, &u)
	if u.AllowanceSeconds != 10800 || u.AllowanceDays["mon"] != 3600 {
		t.Errorf("days left out: %+v", u)
	}
	u = User{}
	f.do("PUT", "/api/v1/users/bob", `{"allowance_seconds": 3600, "allowance_days": {}, "devices": [{"type": "mac", "value": "aa:bb:cc:dd:ee:09"}]}`, &u)
	if u.AllowanceSeconds != 3600 || u.AllowanceDays != nil {
		t.Errorf("days removed: %+v", u)
	}
	if code := f.do("PUT", "/api/v1/users/bob", `{"allowance_seconds": 3600, "allowance_days": {"mon": 90000}}`, nil); code != http.StatusBadRequest {
		t.Errorf("25 hours: %d", code)
	}
}
