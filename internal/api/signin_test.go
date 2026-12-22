package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/filter"
)

// Devices on the uplink network (home, but outside the fixture's
// 192.168.1.0/24 rule): random (private) MAC addresses, and one from a
// factory.
const (
	newPhoneIP   = "192.168.0.30"
	newPhoneMAC  = "02:aa:00:00:00:30"
	otherNewIP   = "192.168.0.31"
	otherNewMAC  = "02:aa:00:00:00:31"
	guestIP      = "192.168.0.32"
	guestMAC     = "06:aa:00:00:00:32"
	guestNewIP   = "192.168.0.33"
	guestNewMAC  = "0a:aa:00:00:00:33"
	consoleIP    = "192.168.0.40"
	consoleMAC   = "00:11:22:00:00:40"
	parentIP     = "192.168.0.50"
	parentMAC    = "0e:aa:00:00:00:50"
	signinCookie = "fltr_signin"
)

type signinFixture struct {
	*pageFixture
	profiles string
	changes  int
	events   []string
}

func newSigninFixture(t *testing.T) *signinFixture {
	f := &signinFixture{pageFixture: newPageFixture(t)}
	f.profiles = filepath.Join(f.dir, "profiles.json")
	f.srv.signin.profilePath = f.profiles
	f.srv.cfg.SessionsChanged = func() { f.changes++ }
	f.srv.cfg.Event = func(kind, msg string) { f.events = append(f.events, kind+": "+msg) }
	// A one-cable appliance: the router's network (192.168.0.0/24) is home.
	home, uplink := testHome().Contains, netip.MustParsePrefix("192.168.0.0/24")
	f.srv.cfg.Home = func(ip netip.Addr) bool { return home(ip) || uplink.Contains(ip) }
	for _, call := range []struct{ method, path, body string }{
		{"PUT", "/api/v1/users/kid", `{"allowance_seconds": 3600}`},
		{"PUT", "/api/v1/users/kid/pin", `{"pin": "1234"}`},
		{"PUT", "/api/v1/users/nopin", `{"allowance_seconds": 3600}`},
		{"PUT", "/api/v1/signin", `{"enabled": true}`},
	} {
		if code := f.do(call.method, call.path, call.body, nil); code != http.StatusOK {
			t.Fatalf("%s %s = %d", call.method, call.path, code)
		}
	}
	return f
}

func (f *signinFixture) see(ip, mac string) {
	hw, _ := net.ParseMAC(mac)
	f.srv.Seen(netip.MustParseAddr(ip), hw, "", "", "", f.now)
}

func (f *signinFixture) held() []string {
	f.t.Helper()
	hw, _ := f.srv.SyncSignIn()
	var out []string
	for _, h := range hw {
		out = append(out, h.String())
	}
	slices.Sort(out)
	return out
}

func (f *signinFixture) readProfiles() filter.DeviceProfiles {
	f.t.Helper()
	var p filter.DeviceProfiles
	b, err := os.ReadFile(f.profiles)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := json.Unmarshal(b, &p); err != nil {
		f.t.Fatal(err)
	}
	return p
}

// page sends a page request as the device at ip and returns the recorder.
func (f *signinFixture) page(method, path, ip, host string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	f.t.Helper()
	var r *http.Request
	if form != nil {
		r = httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	r.RemoteAddr = ip + ":50000"
	r.Host = host
	r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.ParseIP("192.168.1.1"), Port: 80}))
	w := httptest.NewRecorder()
	f.srv.PageHandler().ServeHTTP(w, r)
	return w
}

func cookieFrom(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == signinCookie {
			return c
		}
	}
	return nil
}

func TestSignInPerson(t *testing.T) {
	f := newSigninFixture(t)
	var kid User
	if f.do("GET", "/api/v1/users/kid", "", &kid); !kid.HasPIN {
		t.Fatal("has_pin not reported")
	}
	f.see(newPhoneIP, newPhoneMAC)
	f.see(consoleIP, consoleMAC)             // a factory address: never held
	f.see(alicePhoneIP, "02:00:00:00:00:99") // a rule (192.168.1.0/24) covers it
	if got := f.held(); !slices.Equal(got, []string{newPhoneMAC}) {
		t.Fatalf("held = %v", got)
	}
	if p := f.readProfiles(); len(p.Held) != 1 || p.Held[0].String() != newPhoneIP {
		t.Errorf("profiles = %+v", p)
	}

	// Its connection check lands on the sign-in page; others' don't.
	w := f.page("GET", "/generate_204", newPhoneIP, "connectivitycheck.gstatic.com", nil)
	if w.Code != http.StatusFound || w.Header().Get("Location") != "http://my.fltr.us/signin" {
		t.Errorf("held connection check = %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := f.page("GET", "/generate_204", consoleIP, "connectivitycheck.gstatic.com", nil); w.Code != http.StatusMisdirectedRequest {
		t.Errorf("not held = %d", w.Code)
	}
	if w := f.page("GET", "/", newPhoneIP, "my.fltr.us", nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/signin" {
		t.Errorf("held page = %d %q", w.Code, w.Header().Get("Location"))
	}
	w = f.page("GET", "/signin", newPhoneIP, "my.fltr.us", nil)
	if body := w.Body.String(); !strings.Contains(body, `value="kid"`) || strings.Contains(body, `value="nopin"`) || !strings.Contains(body, "I'm a guest") {
		t.Errorf("sign-in form:\n%s", body)
	}

	form := func(pin string) url.Values {
		return url.Values{"token": {f.token(newPhoneIP)}, "kind": {"person"}, "user": {"kid"}, "pin": {pin}}
	}
	if w := f.page("POST", "/signin", newPhoneIP, "my.fltr.us", form("9999")); w.Header().Get("Location") != "/signin?n=pin" {
		t.Errorf("wrong PIN = %q", w.Header().Get("Location"))
	}
	w = f.page("POST", "/signin", newPhoneIP, "my.fltr.us", form("1234"))
	if w.Header().Get("Location") != "/signin" || cookieFrom(w) == nil {
		t.Fatalf("right PIN = %q, cookie %v", w.Header().Get("Location"), cookieFrom(w))
	}
	if f.changes != 1 || len(f.events) != 1 || !strings.HasPrefix(f.events[0], EventSignIn+": Kid signed in") {
		t.Errorf("changes = %d, events = %q", f.changes, f.events)
	}
	if got := f.held(); len(got) != 0 {
		t.Errorf("held after signing in = %v", got)
	}
	if d := f.srv.SessionDevices(); !slices.Equal(d["kid"], []string{newPhoneMAC}) {
		t.Errorf("session devices = %v", d)
	}
	if w := f.page("GET", "/signin", newPhoneIP, "my.fltr.us", nil); !strings.Contains(w.Body.String(), "Signed in as Kid") {
		t.Errorf("signed-in page:\n%s", w.Body.String())
	}

	// Ends at the daily reset.
	var sessions []SessionView
	f.do("GET", "/api/v1/sessions", "", &sessions)
	if len(sessions) != 1 || sessions[0].Kind != SessionPerson || !sessions[0].End.Equal(f.srv.cfg.Tracker.PeriodStart(f.now).AddDate(0, 0, 1)) {
		t.Errorf("sessions = %+v", sessions)
	}
	f.now = sessions[0].End.Add(time.Second)
	if _, changed := f.srv.SyncSignIn(); !changed {
		t.Error("an ended person session doesn't rebuild the policy")
	}
}

func TestSignInPINLockout(t *testing.T) {
	f := newSigninFixture(t)
	f.see(otherNewIP, otherNewMAC)
	f.held()
	for i := 0; i < maxPINFails; i++ {
		f.page("POST", "/signin", otherNewIP, "my.fltr.us", url.Values{"token": {f.token(otherNewIP)}, "kind": {"person"}, "user": {"kid"}, "pin": {"0000"}})
	}
	w := f.page("POST", "/signin", otherNewIP, "my.fltr.us", url.Values{"token": {f.token(otherNewIP)}, "kind": {"person"}, "user": {"kid"}, "pin": {"1234"}})
	if w.Header().Get("Location") != "/signin?n=locked" {
		t.Errorf("right PIN while locked = %q", w.Header().Get("Location"))
	}
	if len(f.events) != 1 || !strings.HasPrefix(f.events[0], EventPINLocked) {
		t.Errorf("events = %q", f.events)
	}
	f.now = f.now.Add(pinLockout)
	w = f.page("POST", "/signin", otherNewIP, "my.fltr.us", url.Values{"token": {f.token(otherNewIP)}, "kind": {"person"}, "user": {"kid"}, "pin": {"1234"}})
	if w.Header().Get("Location") != "/signin" {
		t.Errorf("after the lockout = %q", w.Header().Get("Location"))
	}
}

func TestSignInGuest(t *testing.T) {
	f := newSigninFixture(t)
	f.see(guestIP, guestMAC)
	f.held()
	w := f.page("POST", "/signin", guestIP, "my.fltr.us", url.Values{"token": {f.token(guestIP)}, "kind": {"guest"}, "guest": {"Sam"}, "message": {"visiting Alex"}})
	if w.Header().Get("Location") != "/signin/wait" {
		t.Fatalf("guest request = %d %q", w.Code, w.Header().Get("Location"))
	}
	if len(f.notified) != 1 || !strings.Contains(f.notified[0], "Sam wants to go online as a guest") {
		t.Errorf("notified = %q", f.notified)
	}
	if w := f.page("GET", "/signin/wait", guestIP, "my.fltr.us", nil); !strings.Contains(w.Body.String(), "Waiting for a parent") || !strings.Contains(w.Body.String(), `http-equiv="refresh"`) {
		t.Errorf("waiting page:\n%s", w.Body.String())
	}
	if w := f.page("GET", "/signin", guestIP, "my.fltr.us", nil); w.Header().Get("Location") != "/signin/wait" {
		t.Errorf("sign-in while waiting = %q", w.Header().Get("Location"))
	}

	var reqs []Request
	f.do("GET", "/api/v1/requests", "", &reqs)
	if len(reqs) != 1 || reqs[0].Kind != RequestGuest || reqs[0].Guest != "Sam" {
		t.Fatalf("requests = %+v", reqs)
	}
	tooLate := f.now.Add(8 * 24 * time.Hour).Format(time.RFC3339)
	if code := f.do("POST", "/api/v1/requests/"+reqs[0].ID, `{"decision":"allow","until":"`+tooLate+`"}`, nil); code != http.StatusBadRequest {
		t.Errorf("8 days = %d", code)
	}
	var done Request
	if code := f.do("POST", "/api/v1/requests/"+reqs[0].ID, `{"decision":"allow"}`, &done); code != http.StatusOK {
		t.Fatalf("allow = %d", code)
	}
	if want := time.Date(2026, 10, 13, 0, 0, 0, 0, time.UTC); done.Until == nil || !done.Until.Equal(want) {
		t.Errorf("until = %v, want midnight %v", done.Until, want)
	}
	if got := f.held(); len(got) != 0 {
		t.Errorf("held after being let in = %v", got)
	}
	if p := f.readProfiles(); len(p.Guests) != 1 || p.Guests[0].String() != guestIP || len(p.Held) != 0 {
		t.Errorf("profiles = %+v", p)
	}
	w = f.page("GET", "/signin/wait", guestIP, "my.fltr.us", nil)
	cookie := cookieFrom(w)
	if !strings.Contains(w.Body.String(), "Welcome, Sam") || cookie == nil {
		t.Fatalf("let in:\n%s", w.Body.String())
	}

	// Back with a new random address: the cookie signs it in again.
	f.see(guestNewIP, guestNewMAC)
	if got := f.held(); !slices.Equal(got, []string{guestNewMAC}) {
		t.Fatalf("held = %v", got)
	}
	if w := f.page("GET", "/signin", guestNewIP, "my.fltr.us", nil, cookie); !strings.Contains(w.Body.String(), "Welcome, Sam") {
		t.Errorf("back with the cookie:\n%s", w.Body.String())
	}
	if got := f.held(); len(got) != 0 {
		t.Errorf("held after the cookie = %v", got)
	}

	// A parent extends the stay, within a week, then signs the guest out.
	var sessions []SessionView
	f.do("GET", "/api/v1/sessions", "", &sessions)
	if len(sessions) != 1 || len(sessions[0].Devices) != 2 || sessions[0].Latest == nil {
		t.Fatalf("sessions = %+v", sessions)
	}
	id := sessions[0].ID
	if code := f.do("PUT", "/api/v1/sessions/"+id, `{"until":"`+tooLate+`"}`, nil); code != http.StatusBadRequest {
		t.Errorf("extend past a week = %d", code)
	}
	later := f.now.Add(3 * 24 * time.Hour).Format(time.RFC3339)
	if code := f.do("PUT", "/api/v1/sessions/"+id, `{"until":"`+later+`"}`, nil); code != http.StatusOK {
		t.Errorf("extend = %d", code)
	}
	// Quiet for an hour (a connection that carries nothing new to see):
	// signed out, it's held again all the same.
	f.now = f.now.Add(time.Hour)
	if code := f.do("DELETE", "/api/v1/sessions/"+id, "", nil); code != http.StatusNoContent {
		t.Errorf("sign out = %d", code)
	}
	if got := f.held(); !slices.Equal(got, []string{guestMAC, guestNewMAC}) {
		t.Errorf("held after signing out = %v", got)
	}
}

func TestSignInGuestDenied(t *testing.T) {
	f := newSigninFixture(t)
	f.see(guestIP, guestMAC)
	f.held()
	f.page("POST", "/signin", guestIP, "my.fltr.us", url.Values{"token": {f.token(guestIP)}, "kind": {"guest"}, "guest": {"Sam"}})
	var reqs []Request
	f.do("GET", "/api/v1/requests", "", &reqs)
	f.do("POST", "/api/v1/requests/"+reqs[0].ID, `{"decision":"deny"}`, nil)
	if w := f.page("GET", "/signin/wait", guestIP, "my.fltr.us", nil); !strings.Contains(w.Body.String(), "Not this time") {
		t.Errorf("denied:\n%s", w.Body.String())
	}
	if got := f.held(); !slices.Equal(got, []string{guestMAC}) {
		t.Errorf("held = %v", got)
	}
	// Three a day per device.
	for i := 0; i < 3; i++ {
		f.page("POST", "/signin", guestIP, "my.fltr.us", url.Values{"token": {f.token(guestIP)}, "kind": {"guest"}, "guest": {"Sam"}})
	}
	w := f.page("POST", "/signin", guestIP, "my.fltr.us", url.Values{"token": {f.token(guestIP)}, "kind": {"guest"}, "guest": {"Sam"}})
	if w.Header().Get("Location") != "/signin?n=limit" {
		t.Errorf("4th request = %q", w.Header().Get("Location"))
	}
}

func TestSignInOffAndParent(t *testing.T) {
	f := newSigninFixture(t)
	f.see(parentIP, parentMAC)
	f.see(newPhoneIP, newPhoneMAC)
	if got := f.held(); len(got) != 2 {
		t.Fatalf("held = %v", got)
	}
	// A paired phone calling the app API is a parent's: never held.
	f.srv.noteParent(netip.MustParseAddr(parentIP))
	if got := f.held(); !slices.Equal(got, []string{newPhoneMAC}) {
		t.Errorf("held after the parent's call = %v", got)
	}
	// Sign-in off: nothing held.
	f.do("PUT", "/api/v1/signin", `{"enabled": false}`, nil)
	if got := f.held(); len(got) != 0 {
		t.Errorf("held with sign-in off = %v", got)
	}
	if w := f.page("POST", "/signin", newPhoneIP, "my.fltr.us", url.Values{"token": {f.token(newPhoneIP)}, "kind": {"guest"}, "guest": {"Sam"}}); w.Header().Get("Location") != "/signin?n=notheld" {
		t.Errorf("guest request when not held = %q", w.Header().Get("Location"))
	}
}

func TestPutUserKeepsBedtimeAndPIN(t *testing.T) {
	f := newSigninFixture(t)
	f.do("PUT", "/api/v1/users/kid/bedtime", `{"from":"21:00","to":"06:00"}`, nil)
	f.do("PUT", "/api/v1/users/kid", `{"allowance_seconds": 7200}`, nil)
	var kid User
	f.do("GET", "/api/v1/users/kid", "", &kid)
	if kid.Bedtime == nil || !kid.HasPIN || kid.AllowanceSeconds != 7200 {
		t.Errorf("after PUT = %+v", kid)
	}
}

// A full held list makes room for a newly seen device by dropping the one
// seen longest ago, so made-up addresses can't fill it and let others by.
func TestDropOldestHeld(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	sg := &signin{held: map[string]*heldDevice{
		"02:00:00:00:00:01": {LastSeen: now.Add(-3 * time.Minute)},
		"02:00:00:00:00:02": {LastSeen: now.Add(-time.Minute)},
	}}
	if !sg.dropOldestHeld(now) {
		t.Fatal("no room made for a device seen now")
	}
	if _, ok := sg.held["02:00:00:00:00:01"]; ok || len(sg.held) != 1 {
		t.Errorf("held = %v, want only the one seen a minute ago", sg.held)
	}
	if sg.dropOldestHeld(now.Add(-2 * time.Minute)) {
		t.Error("dropped a device seen more recently than the new one")
	}
}

// PIN attempts made at once count as if made one by one: no more than
// maxPINFails are checked before sign-in locks, and a right PIN checked
// meanwhile doesn't undo the lockout.
func TestPINAttemptsAtOnce(t *testing.T) {
	f := newFixture(t)
	now := f.now
	n := 0
	for f.srv.pinTry("sam", now) {
		n++
		if n > 2*maxPINFails {
			break
		}
	}
	if n != maxPINFails {
		t.Fatalf("%d attempts checked at once, want %d", n, maxPINFails)
	}
	locked := false
	for range maxPINFails - 1 {
		locked = f.srv.pinDone("sam", false, now) || locked
	}
	if !f.srv.pinDone("sam", false, now) || locked {
		t.Error("the last wrong PIN didn't lock sign-in, or an earlier one did")
	}
	if f.srv.pinTry("sam", now.Add(time.Minute)) {
		t.Error("an attempt was let in while locked")
	}
	// A right PIN admitted before the lockout doesn't clear it.
	f.srv.signin.pinFails["sam"].pending++
	f.srv.pinDone("sam", true, now.Add(time.Minute))
	if f.srv.pinTry("sam", now.Add(2*time.Minute)) {
		t.Error("a right PIN cleared a lockout made meanwhile")
	}
	if !f.srv.pinTry("sam", now.Add(pinLockout+time.Minute)) {
		t.Error("still locked after the lockout")
	}
}

// A person's session that add drops (it ended) is still reported by
// expire, so whose devices are whose gets rebuilt.
func TestSessionAddReportsPeople(t *testing.T) {
	st := newSessionStore("")
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	st.add(Session{ID: "p", Kind: SessionPerson, User: "sam", MACs: []string{"aa:00:00:00:00:01"}, End: now.Add(time.Hour)}, now)
	st.expire(now)
	later := now.Add(2 * time.Hour)
	st.add(Session{ID: "g", Kind: SessionGuest, MACs: []string{"aa:00:00:00:00:02"}, End: later.Add(time.Hour)}, later)
	if !st.expire(later) {
		t.Error("expire didn't report the person's session add dropped")
	}
	if st.expire(later) {
		t.Error("reported twice")
	}
}

// With a certificate, PINs and session cookies go over HTTPS only; without
// one, signing in still works over HTTP.
func TestSignInHTTPS(t *testing.T) {
	f := newSigninFixture(t)
	cert, _ := testPageCert(t)
	cur := cert
	f.srv.cfg.PageCert = func() *tls.Certificate { return cur }
	f.see(newPhoneIP, newPhoneMAC)
	f.held()
	form := url.Values{"token": {f.token(newPhoneIP)}, "kind": {"person"}, "user": {"kid"}, "pin": {"1234"}}

	for _, c := range []struct {
		method, path, host, want string
		form                     url.Values
		code                     int
	}{
		{"GET", "/signin?n=pin", "my.fltr.us", "https://my.fltr.us/signin?n=pin", nil, http.StatusFound},
		{"GET", "/signin", "fltr.home", "https://my.fltr.us/signin", nil, http.StatusFound},
		{"GET", "/signin/wait", "192.168.1.1", "https://my.fltr.us/signin/wait", nil, http.StatusFound},
		{"POST", "/signin", "my.fltr.us", "https://my.fltr.us/signin?n=token", form, http.StatusSeeOther},
	} {
		w := f.page(c.method, c.path, newPhoneIP, c.host, c.form)
		if w.Code != c.code || w.Header().Get("Location") != c.want || cookieFrom(w) != nil {
			t.Errorf("HTTP %s %s%s = %d %q, cookie %v", c.method, c.host, c.path, w.Code, w.Header().Get("Location"), cookieFrom(w))
		}
	}
	if len(f.srv.signin.sessions.all(f.now)) != 0 {
		t.Fatal("signed in over HTTP")
	}

	// The same form over HTTPS signs in, with a Secure cookie.
	r := httptest.NewRequest("POST", "https://my.fltr.us/signin", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = newPhoneIP + ":50000"
	w := httptest.NewRecorder()
	f.srv.PageHandler().ServeHTTP(w, r)
	if c := cookieFrom(w); w.Header().Get("Location") != "/signin" || c == nil || !c.Secure {
		t.Errorf("HTTPS sign-in = %d %q, cookie %v", w.Code, w.Header().Get("Location"), c)
	}

	// No certificate (none yet, or it expired): HTTP works.
	cur = nil
	f.see(otherNewIP, otherNewMAC)
	f.held()
	form.Set("token", f.token(otherNewIP))
	w = f.page("POST", "/signin", otherNewIP, "my.fltr.us", form)
	if c := cookieFrom(w); w.Header().Get("Location") != "/signin" || c == nil || c.Secure {
		t.Errorf("HTTP sign-in without a certificate = %d %q, cookie %v", w.Code, w.Header().Get("Location"), c)
	}
}
