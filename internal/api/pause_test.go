package api

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestPauseHome(t *testing.T) {
	f, _, _ := smartFixture(t) // the doorbell, a smart home device
	gw, _ := net.ParseMAC("aa:bb:cc:00:00:01")
	f.srv.cfg.Gateway = func() (netip.Addr, net.HardwareAddr) { return netip.MustParseAddr("192.168.1.1"), gw }
	phone, _ := net.ParseMAC("aa:bb:cc:00:00:50") // the fixture's requests come from 192.168.1.50
	tablet, _ := net.ParseMAC("aa:bb:cc:00:00:77")
	f.srv.Seen(netip.MustParseAddr("192.168.1.50"), phone, "", "", "", f.now)
	f.srv.Seen(netip.MustParseAddr("192.168.1.77"), tablet, "", "", "", f.now)
	f.do("PUT", "/api/v1/smart-home/"+doorbellMAC, "", nil)

	var st pauseState
	if code := f.do("GET", "/api/v1/pause", "", &st); code != http.StatusOK || st.Paused {
		t.Fatalf("GET before = %d %+v", code, st)
	}
	if on, _ := f.srv.Pause(); on {
		t.Fatal("paused before PUT")
	}

	// Paused for an hour, for dinner.
	if code := f.do("PUT", "/api/v1/pause", `{"seconds":3600}`, &st); code != http.StatusOK ||
		!st.Paused || st.From == nil || !st.From.Equal(f.now) || st.Until == nil || !st.Until.Equal(f.now.Add(time.Hour)) {
		t.Fatalf("PUT = %d %+v", code, st)
	}
	if n := len(f.audits); n == 0 || f.audits[n-1].Change != "home_paused" {
		t.Errorf("audit = %+v", f.audits)
	}
	on, exempt := f.srv.Pause()
	if !on {
		t.Fatal("not paused after PUT")
	}
	var got []string
	for _, m := range exempt {
		got = append(got, m.String())
	}
	slices.Sort(got)
	// The router, the phone the app is used on and the doorbell; not the tablet.
	if want := []string{doorbellMAC, gw.String(), phone.String()}; !slices.Equal(got, want) {
		t.Errorf("exempt = %v, want %v", got, want)
	}
	if !f.srv.staysOnline(phone.String()) || f.srv.staysOnline(tablet.String()) {
		t.Error("staysOnline is wrong")
	}

	// The phone stays known as the app's across new flows of its own.
	f.srv.Seen(netip.MustParseAddr("192.168.1.50"), phone, "", "", "", f.now.Add(time.Minute))
	var ds []Device
	f.do("GET", "/api/v1/devices", "", &ds)
	if i := slices.IndexFunc(ds, func(d Device) bool { return d.MAC == phone.String() }); i < 0 || ds[i].AppSeen.IsZero() {
		t.Errorf("phone listed without app_seen: %+v", ds)
	}

	// Over when the hour is up.
	f.now = f.now.Add(time.Hour)
	if code := f.do("GET", "/api/v1/pause", "", &st); code != http.StatusOK || st.Paused {
		t.Errorf("GET after the hour = %d %+v", code, st)
	}
	if on, _ := f.srv.Pause(); on {
		t.Error("still paused after the hour")
	}

	// Until resumed, then resumed.
	st = pauseState{}
	if code := f.do("PUT", "/api/v1/pause", "", &st); code != http.StatusOK || !st.Paused || st.Until != nil {
		t.Fatalf("PUT with no body = %d %+v", code, st)
	}
	f.now = f.now.Add(48 * time.Hour)
	if on, _ := f.srv.Pause(); !on {
		t.Error("a pause until resumed ended by itself")
	}
	if code := f.do("DELETE", "/api/v1/pause", "", &st); code != http.StatusOK || st.Paused {
		t.Fatalf("DELETE = %d %+v", code, st)
	}
	if n := len(f.audits); f.audits[n-1].Change != "home_resumed" {
		t.Errorf("audit = %+v", f.audits[n-1])
	}
	if on, _ := f.srv.Pause(); on {
		t.Error("paused after DELETE")
	}

	for _, body := range []string{`{"seconds":-1}`, `{"seconds":86401}`, `{"minutes":5}`} {
		if code := f.do("PUT", "/api/v1/pause", body, nil); code != http.StatusBadRequest {
			t.Errorf("PUT %s = %d, want 400", body, code)
		}
	}
}

func TestAppRecent(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	for seen, want := range map[time.Time]bool{
		{}:                              false,
		now.Add(-24 * time.Hour):        true,
		now.Add(-appExempt):             true,
		now.Add(-appExempt - time.Hour): false, // used the app long ago: paused like any device
	} {
		if got := appRecent(seen, now); got != want {
			t.Errorf("appRecent(%v) = %v, want %v", seen, got, want)
		}
	}
}
