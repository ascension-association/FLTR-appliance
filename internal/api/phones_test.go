package api

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPhones(t *testing.T) {
	f := newFixture(t)

	// The appliance's token only pairs a phone.
	if code := f.doAs(f.setup, "GET", "/api/v1/status", "", nil); code != http.StatusUnauthorized {
		t.Fatalf("status with the appliance's token = %d, want 401", code)
	}
	var paired struct{ ID, Name, Token string }
	if code := f.doAs(f.setup, "POST", "/api/v1/phones", `{"name":"Mom's phone"}`, &paired); code != http.StatusCreated ||
		paired.ID == "" || len(paired.Token) != 64 || paired.Name != "Mom's phone" {
		t.Fatalf("POST /phones = %d %+v", code, paired)
	}
	if code := f.doAs(paired.Token, "GET", "/api/v1/status", "", nil); code != http.StatusOK {
		t.Fatalf("status with the new phone's token = %d", code)
	}
	if code := f.doAs(paired.Token, "POST", "/api/v1/phones", "", nil); code != http.StatusConflict {
		t.Errorf("a paired phone pairing again = %d, want 409", code)
	}
	if code := f.doAs(f.setup, "POST", "/api/v1/phones", `{"name":"`+strings.Repeat("x", 65)+`"}`, nil); code != http.StatusBadRequest {
		t.Errorf("long name = %d, want 400", code)
	}

	// Away from the home network, the appliance's token pairs nothing.
	r := httptest.NewRequest("POST", "/api/v1/phones", nil)
	r.RemoteAddr = "203.0.113.5:1234"
	r.Header.Set("Authorization", "Bearer "+f.setup)
	w := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("POST /phones from outside = %d, want 403", w.Code)
	}

	// An invitation pairs one phone, once, and nothing else.
	var inv struct {
		Token   string
		Expires time.Time
	}
	if code := f.do("POST", "/api/v1/phones/invite", "", &inv); code != http.StatusCreated || len(inv.Token) != 64 || !inv.Expires.Equal(f.now.Add(inviteTTL)) {
		t.Fatalf("POST /phones/invite = %d %+v", code, inv)
	}
	if code := f.doAs(inv.Token, "GET", "/api/v1/status", "", nil); code != http.StatusUnauthorized {
		t.Errorf("status with an invitation = %d, want 401", code)
	}
	var dad struct{ ID, Token string }
	if code := f.doAs(inv.Token, "POST", "/api/v1/phones", `{"name":"Dad's phone"}`, &dad); code != http.StatusCreated {
		t.Fatalf("POST /phones with an invitation = %d", code)
	}
	if code := f.doAs(inv.Token, "POST", "/api/v1/phones", "", nil); code != http.StatusUnauthorized {
		t.Errorf("an invitation used twice = %d, want 401", code)
	}
	f.do("POST", "/api/v1/phones/invite", "", &inv)
	f.now = f.now.Add(inviteTTL)
	if code := f.doAs(inv.Token, "POST", "/api/v1/phones", "", nil); code != http.StatusUnauthorized {
		t.Errorf("an expired invitation = %d, want 401", code)
	}

	// Seen on the home network, a phone's MAC address is recorded, for its name in the Devices tab.
	mac, _ := net.ParseMAC("5c:33:7b:e1:50:a6")
	f.srv.Seen(netip.MustParseAddr("192.168.1.50"), mac, "", "", "", f.now)
	var list []Phone
	if code := f.do("GET", "/api/v1/phones", "", &list); code != http.StatusOK || len(list) != 3 || !list[0].This || list[1].This || list[1].Hash != "" {
		t.Fatalf("GET /phones = %d %+v", code, list)
	}
	if list[0].MAC != mac.String() {
		t.Errorf("this phone's MAC = %q, want %s", list[0].MAC, mac)
	}

	// Removed: cut off, and the others stay paired.
	if code := f.doAs(paired.Token, "DELETE", "/api/v1/phones/"+dad.ID, "", &list); code != http.StatusOK || len(list) != 2 {
		t.Fatalf("DELETE /phones = %d %+v", code, list)
	}
	if code := f.doAs(dad.Token, "GET", "/api/v1/status", "", nil); code != http.StatusUnauthorized {
		t.Errorf("a removed phone = %d, want 401", code)
	}
	if code := f.do("DELETE", "/api/v1/phones/"+dad.ID, "", nil); code != http.StatusNotFound {
		t.Errorf("removing it again = %d, want 404", code)
	}
	if n := len(f.audits); n < 3 {
		t.Errorf("audits = %+v", f.audits)
	}

	// Kept across restarts, and dropped with a new appliance token.
	dir := filepath.Join(f.dir, "api")
	if got := newPhoneTokens(dir, f.setup).list(); len(got) != 2 {
		t.Errorf("phones after a restart = %+v", got)
	}
	if got := newPhoneTokens(dir, "another token").list(); len(got) != 0 {
		t.Errorf("phones after a new token = %+v", got)
	}
}

// A removal the appliance can't save still cuts the phone off, but
// answers 500, since the phone would be back after a restart; the same
// DELETE again tries saving again.
func TestDeletePhoneSaveFails(t *testing.T) {
	f := newFixture(t)
	var a, b struct{ ID, Token string }
	f.doAs(f.setup, "POST", "/api/v1/phones", `{"name":"A"}`, &a)
	f.doAs(f.setup, "POST", "/api/v1/phones", `{"name":"B"}`, &b)

	path := f.srv.apps.path
	f.srv.apps.path = filepath.Join(f.dir, "missing", "phones.json")
	if code := f.doAs(a.Token, "DELETE", "/api/v1/phones/"+b.ID, "", nil); code != http.StatusInternalServerError {
		t.Fatalf("DELETE with a failing save = %d, want 500", code)
	}
	if code := f.doAs(b.Token, "GET", "/api/v1/status", "", nil); code != http.StatusUnauthorized {
		t.Errorf("the removed phone = %d, want 401", code)
	}
	if code := f.doAs(a.Token, "DELETE", "/api/v1/phones/"+b.ID, "", nil); code != http.StatusInternalServerError {
		t.Errorf("again, still failing = %d, want 500", code)
	}
	if got := newPhoneTokens(filepath.Dir(path), f.setup).list(); len(got) != 3 {
		t.Errorf("phones on disk = %d, want all three still", len(got))
	}

	f.srv.apps.path = path
	var list []Phone
	if code := f.doAs(a.Token, "DELETE", "/api/v1/phones/"+b.ID, "", &list); code != http.StatusOK || len(list) != 2 {
		t.Fatalf("again, saving = %d %+v", code, list)
	}
	if got := newPhoneTokens(filepath.Dir(path), f.setup).list(); len(got) != 2 || slices.ContainsFunc(got, func(p Phone) bool { return p.ID == b.ID }) {
		t.Errorf("phones on disk = %+v, want B gone", got)
	}
	if code := f.doAs(a.Token, "DELETE", "/api/v1/phones/"+b.ID, "", nil); code != http.StatusNotFound {
		t.Errorf("once saved = %d, want 404", code)
	}

	// A pairing that can't be saved isn't made.
	f.srv.apps.path = filepath.Join(f.dir, "missing", "phones.json")
	if code := f.doAs(f.setup, "POST", "/api/v1/phones", `{"name":"C"}`, nil); code != http.StatusInternalServerError {
		t.Errorf("POST with a failing save = %d, want 500", code)
	}
	f.srv.apps.path = path
	if got := f.srv.apps.list(); len(got) != 2 {
		t.Errorf("phones after a failed pairing = %+v", got)
	}
}
