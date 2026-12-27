package api

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/family"
	"github.com/ascension-association/FLTR-appliance/internal/policy"
)

type linked struct {
	ID, User, Token string
	FamilyKey       string `json:"family_key"`
	Rules           family.Signed
}

// link links a phone to user, as the two apps do.
func (f *fixture) link(user, name string) linked {
	f.t.Helper()
	var code struct{ Token string }
	if c := f.do("POST", "/api/v1/users/"+user+"/companions", "", &code); c != http.StatusCreated {
		f.t.Fatalf("a link code for %s = %d", user, c)
	}
	var l linked
	if c := f.doAs(code.Token, "POST", "/api/v1/companion/link", `{"name":"`+name+`","app_version":"0.1.0","later":1}`, &l); c != http.StatusCreated {
		f.t.Fatalf("linking = %d", c)
	}
	return l
}

func (f *fixture) rules(l linked, m family.Signed) CompanionRules {
	f.t.Helper()
	b, err := family.Verify(l.FamilyKey, rulesPurpose, m)
	if err != nil {
		f.t.Fatal(err)
	}
	var r CompanionRules
	if err := json.Unmarshal(b, &r); err != nil {
		f.t.Fatal(err)
	}
	return r
}

func (f *fixture) sync(l linked, body string) CompanionRules {
	f.t.Helper()
	var out struct{ Rules family.Signed }
	if c := f.doAs(l.Token, "POST", "/api/v1/companion/sync", body, &out); c != http.StatusOK {
		f.t.Fatalf("sync %s = %d", body, c)
	}
	return f.rules(l, out.Rules)
}

func TestCompanionLink(t *testing.T) {
	f := newFixture(t)
	if c := f.do("POST", "/api/v1/users/nobody/companions", "", nil); c != http.StatusNotFound {
		t.Errorf("a code for nobody = %d, want 404", c)
	}
	var code struct {
		Token   string
		Expires time.Time
	}
	f.do("POST", "/api/v1/users/alice/companions", "", &code)
	if !code.Expires.Equal(f.now.Add(inviteTTL)) {
		t.Errorf("expires = %v", code.Expires)
	}
	// A link code links, and does nothing else: not even pair a parent's phone.
	for _, p := range []string{"GET /api/v1/status", "POST /api/v1/phones", "POST /api/v1/companion/sync"} {
		m, path, _ := strings.Cut(p, " ")
		if c := f.doAs(code.Token, m, path, "", nil); c != http.StatusForbidden {
			t.Errorf("%s with a link code = %d, want 403", p, c)
		}
	}
	// And only a link code links.
	for name, tok := range map[string]string{"a parent's": f.token, "the appliance's": f.setup} {
		if c := f.doAs(tok, "POST", "/api/v1/companion/link", "", nil); c != http.StatusForbidden && c != http.StatusUnauthorized {
			t.Errorf("linking with %s token = %d", name, c)
		}
	}
	if c := f.do("POST", "/api/v1/companion/sync", "", nil); c != http.StatusForbidden {
		t.Errorf("a parent's phone syncing = %d, want 403", c)
	}

	var l linked
	if c := f.doAs(code.Token, "POST", "/api/v1/companion/link", `{"name":"TCL"}`, &l); c != http.StatusCreated || l.User != "alice" || len(l.Token) != 64 {
		t.Fatalf("linking = %d %+v", c, l)
	}
	if c := f.doAs(code.Token, "POST", "/api/v1/companion/link", "", nil); c != http.StatusUnauthorized {
		t.Errorf("a code used twice = %d, want 401", c)
	}
	r := f.rules(l, l.Rules)
	if r.Phone != l.ID || r.User != "alice" || r.AllowanceSeconds != 7200 || r.TimeZone != "UTC" || r.Release ||
		!r.DayStart.Equal(time.Date(2026, 10, 12, 0, 0, 0, 0, time.UTC)) || !r.DayEnd.Equal(r.DayStart.AddDate(0, 0, 1)) {
		t.Errorf("first rules = %+v", r)
	}

	f.do("POST", "/api/v1/users/alice/companions", "", &code)
	f.now = f.now.Add(inviteTTL)
	if c := f.doAs(code.Token, "POST", "/api/v1/companion/link", "", nil); c != http.StatusUnauthorized {
		t.Errorf("an expired code = %d, want 401", c)
	}
	// The key's hash never leaves the appliance.
	var raw json.RawMessage
	f.do("GET", "/api/v1/companions", "", &raw)
	if s := string(raw); !strings.Contains(s, `"TCL"`) || strings.Contains(s, "hash") {
		t.Errorf("GET /companions = %s", s)
	}
}

// The phone's MAC address on the home network is listed, from linking on,
// so the app can find it among the devices.
func TestCompanionMAC(t *testing.T) {
	f := newFixture(t)
	list := func() Companion {
		t.Helper()
		var l []Companion
		if c := f.do("GET", "/api/v1/companions", "", &l); c != http.StatusOK || len(l) != 1 {
			t.Fatalf("GET /companions = %d %+v", c, l)
		}
		return l[0]
	}
	l := f.link("alice", "S21")
	if got := list().MAC; got != "" {
		t.Errorf("MAC of an unseen phone = %q", got)
	}
	for _, m := range []string{"56:50:a3:0a:1b:f8", "5e:33:7b:e1:50:a6"} { // then another random one
		f.now = f.now.Add(time.Minute)
		mac, _ := net.ParseMAC(m)
		f.srv.Seen(netip.MustParseAddr("192.168.1.50"), mac, "", "", "", f.now)
		f.sync(l, `{}`)
		if got := list().MAC; got != m {
			t.Errorf("MAC after a sync = %q, want %s", got, m)
		}
	}
	f.do("DELETE", "/api/v1/companions/"+l.ID+"?forget=true", "", nil)
	f.link("alice", "S21")
	if got := list().MAC; got != "5e:33:7b:e1:50:a6" {
		t.Errorf("MAC right after linking = %q", got)
	}
}

// A linked phone's key opens nothing of a parent's, whatever the request.
func TestCompanionKeyIsLimited(t *testing.T) {
	f := newFixture(t)
	l := f.link("alice", "TCL")
	for _, p := range []string{
		"GET /api/v1/status", "GET /api/v1/users", "GET /api/v1/users/alice", "PUT /api/v1/users/alice", "DELETE /api/v1/users/alice",
		"POST /api/v1/users/alice/extra", "PUT /api/v1/users/alice/pause", "DELETE /api/v1/users/alice/bedtime", "DELETE /api/v1/pause",
		"GET /api/v1/devices", "GET /api/v1/blocks", "GET /api/v1/history", "PUT /api/v1/allowlist/bad.example", "POST /api/v1/reset",
		"GET /api/v1/phones", "POST /api/v1/phones", "POST /api/v1/phones/invite", "GET /api/v1/companions", "DELETE /api/v1/companions/" + l.ID,
		"POST /api/v1/users/alice/companions", "POST /api/v1/companion/link", "GET /api/v1/companion/sync", "POST /api/v1/companion/sync/",
		"PUT /api/v1/remote/phones/x", "POST /api/v1/requests/1",
	} {
		m, path, _ := strings.Cut(p, " ")
		if c := f.doAs(l.Token, m, path, `{}`, nil); c != http.StatusForbidden {
			t.Errorf("%s with a linked phone's key = %d, want 403", p, c)
		}
	}
}

// Syncing doesn't make a phone a parent's: it isn't kept online while the
// home is paused, nor let past the sign-in page.
func TestCompanionIsNotAParentsPhone(t *testing.T) {
	f := newFixture(t)
	// A private address no rule matches, which sign-in would hold.
	var b policy.Builder
	if err := b.Parse(strings.NewReader("mac 02:00:00:00:00:01 user=alice allow=2h\n")); err != nil {
		t.Fatal(err)
	}
	pol := b.Policy()
	f.srv.cfg.Policy = func() *policy.Policy { return pol }
	mac, _ := net.ParseMAC("5e:33:7b:e1:50:a6")
	parent := func() bool {
		se, ok := f.srv.signin.sessions.byMAC(mac.String(), f.now)
		return ok && se.Kind == SessionParent
	}
	f.srv.Seen(netip.MustParseAddr("192.168.1.50"), mac, "", "", "", f.now)
	// Linked straight in the store: the parent's phone in this fixture has
	// the same address.
	code, _, _ := f.srv.companions.code("alice", f.now)
	var l linked
	if c := f.doAs(code, "POST", "/api/v1/companion/link", "", &l); c != http.StatusCreated {
		t.Fatalf("linking = %d", c)
	}
	f.sync(l, `{}`)
	if f.srv.staysOnline(mac.String()) {
		t.Error("a linked phone stays online while the home is paused")
	}
	if parent() {
		t.Error("a linked phone counts as a parent's at sign-in")
	}
	f.do("GET", "/api/v1/status", "", nil)
	if !f.srv.staysOnline(mac.String()) || !parent() {
		t.Error("a parent's phone should be both: this test checks nothing")
	}
}

func TestCompanionRules(t *testing.T) {
	f := newFixture(t)
	l := f.link("alice", "TCL")
	last := f.rules(l, l.Rules)
	// step makes a change and checks the rules got a higher version.
	step := func(what, method, path, body string, ok func(CompanionRules) bool) {
		t.Helper()
		if c := f.do(method, "/api/v1/"+path, body, nil); c >= 300 {
			t.Fatalf("%s = %d", what, c)
		}
		r := f.sync(l, `{}`)
		if r.Version <= last.Version || !ok(r) {
			t.Errorf("%s: version %d after %d, %+v", what, r.Version, last.Version, r)
		}
		last = r
	}
	if r := f.sync(l, `{}`); r.Version != last.Version {
		t.Errorf("version changed by itself: %d after %d", r.Version, last.Version)
	}
	step("extra time", "POST", "users/alice/extra", `{"seconds":900}`, func(r CompanionRules) bool { return r.ExtraSeconds == 900 })
	step("a pause", "PUT", "users/alice/pause", "", func(r CompanionRules) bool { return r.Paused })
	step("a bedtime", "PUT", "users/alice/bedtime", `{"from":"21:00","to":"06:00"}`, func(r CompanionRules) bool { return r.Bedtime != nil && r.Bedtime.From == "21:00" })
	step("a home pause", "PUT", "pause", `{"seconds":600}`, func(r CompanionRules) bool { return r.HomePause != nil })
	step("an allowed site", "PUT", "allowlist/school.example", "", func(r CompanionRules) bool { return len(r.Allow) == 1 })
	step("the smaller list", "PUT", "oisd", `{"big":false}`, func(r CompanionRules) bool { return r.OISDSmall })

	// The pause ends by itself, and a new day starts over.
	f.now = f.now.Add(10 * time.Minute)
	if r := f.sync(l, `{}`); r.HomePause != nil || r.Version <= last.Version {
		t.Errorf("after the home pause: %+v", r)
	}
	f.now = f.now.Add(24 * time.Hour)
	if r := f.sync(l, `{}`); r.Paused || r.ExtraSeconds != 0 || !r.DayStart.Equal(last.DayEnd) {
		t.Errorf("the next day: %+v", r)
	}

	// Use alone is reported without a new version.
	before := f.sync(l, `{}`)
	rules, _, _ := f.srv.companionRules(f.srv.companions.list()[0], f.now)
	rules.UsedSeconds += 60
	if v, _, err := f.srv.companions.sign(rules, f.now); err != nil || v != before.Version {
		t.Errorf("use changed the version: %d after %d, %v", v, before.Version, err)
	}

	// What the phone says about itself is kept.
	f.sync(l, `{"protected":false,"can_lock":false,"app_version":"0.2.0"}`)
	got := newCompanionStore(filepath.Join(f.dir, "api")).list()
	if len(got) != 1 || got[0].AppVersion != "0.2.0" || got[0].Protected == nil || *got[0].Protected || got[0].CanLock == nil || *got[0].CanLock {
		t.Errorf("after a restart = %+v", got)
	}

	// An older Roam Companion doesn't say whether it can lock; one set up again can.
	f.sync(l, `{"protected":false}`)
	if got := f.srv.companions.list(); got[0].CanLock == nil || *got[0].CanLock {
		t.Errorf("without can_lock = %+v", got)
	}
	f.sync(l, `{"can_lock":true}`)
	if got := f.srv.companions.list(); got[0].CanLock == nil || !*got[0].CanLock {
		t.Errorf("set up again = %+v", got)
	}
}

// A waiting sync answers as soon as the rules change, or a newer sync
// comes, or the server closes; otherwise when its time is up.
func TestCompanionSyncWaits(t *testing.T) {
	old := syncCheck
	syncCheck = 5 * time.Millisecond
	defer func() { syncCheck = old }()
	f := newFixture(t)
	l := f.link("alice", "TCL")
	have := f.rules(l, l.Rules).Version
	b, _ := json.Marshal(map[string]any{"version": have, "wait_seconds": 20})
	body := string(b)
	start := func() chan CompanionRules {
		c := make(chan CompanionRules, 1)
		go func() { c <- f.sync(l, body) }()
		time.Sleep(50 * time.Millisecond)
		return c
	}
	want := func(what string, c chan CompanionRules) (r CompanionRules) {
		t.Helper()
		select {
		case r = <-c:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s didn't answer the waiting sync", what)
		}
		return r
	}

	c := start()
	select {
	case r := <-c:
		t.Fatalf("answered with nothing new: %+v", r)
	default:
	}
	c2 := start()
	want("a newer sync", c)
	f.srv.mu.Lock()
	f.srv.cfg.Tracker.SetPaused("user:alice", true, f.now)
	f.srv.mu.Unlock()
	if r := want("a pause", c2); !r.Paused || r.Version <= have {
		t.Errorf("after a pause = %+v", r)
	}

	b, _ = json.Marshal(map[string]any{"version": f.sync(l, `{}`).Version, "wait_seconds": 1})
	body = string(b)
	want("the time being up", start())
	b, _ = json.Marshal(map[string]any{"version": f.sync(l, `{}`).Version, "wait_seconds": 20})
	body = string(b)
	c = start()
	f.srv.Close()
	want("closing", c)
}

func TestCompanionRelease(t *testing.T) {
	f := newFixture(t)
	a, b := f.link("alice", "TCL"), f.link("alice", "WIKO")

	// A person with a linked phone can't be deleted from under it.
	f.do("PUT", "/api/v1/users/alice", `{"allowance_seconds":3600,"devices":[]}`, nil)
	if c := f.do("DELETE", "/api/v1/users/alice", "", nil); c != http.StatusConflict {
		t.Errorf("deleting a person with a linked phone = %d, want 409", c)
	}

	var list []Companion
	if c := f.do("DELETE", "/api/v1/companions/"+a.ID, "", &list); c != http.StatusOK || len(list) != 2 || !list[0].Releasing || list[1].Releasing {
		t.Fatalf("releasing = %d %+v", c, list)
	}
	ra := f.sync(a, `{}`)
	if !ra.Release || ra.Phone != a.ID {
		t.Errorf("the released phone's rules = %+v", ra)
	}
	if rb := f.sync(b, `{}`); rb.Release || rb.Phone != b.ID {
		t.Errorf("the other phone's rules = %+v", rb)
	}
	if c := f.doAs(a.Token, "POST", "/api/v1/companion/sync", `{"released":true}`, nil); c != http.StatusOK {
		t.Errorf("confirming = %d", c)
	}
	if c := f.doAs(a.Token, "POST", "/api/v1/companion/sync", `{}`, nil); c != http.StatusUnauthorized {
		t.Errorf("syncing after = %d, want 401", c)
	}
	if c := f.do("DELETE", "/api/v1/companions/"+b.ID+"?forget=true", "", &list); c != http.StatusOK || len(list) != 0 {
		t.Errorf("forgetting = %d %+v", c, list)
	}
	if c := f.do("DELETE", "/api/v1/companions/"+b.ID, "", nil); c != http.StatusNotFound {
		t.Errorf("releasing a forgotten phone = %d, want 404", c)
	}
	if c := f.do("DELETE", "/api/v1/users/alice", "", nil); c != http.StatusNoContent {
		t.Errorf("deleting the person now = %d", c)
	}
	// Released with its recovery code: the parent can tell.
	c := f.link("alice", "PH-1")
	f.doAs(c.Token, "POST", "/api/v1/companion/sync", `{"released":true}`, nil)
	if d := f.audits[len(f.audits)-1].Detail; d != "PH-1, alice's phone with Roam Companion was released on the phone itself" {
		t.Errorf("audit = %q", d)
	}
}

// Links survive unpairing the parents' phones, and a key that can't be read
// stops syncs rather than being replaced by one no phone obeys.
func TestCompanionStore(t *testing.T) {
	f := newFixture(t)
	l := f.link("alice", "TCL")
	dir := filepath.Join(f.dir, "api")
	v := f.sync(l, `{}`).Version
	os.Remove(filepath.Join(dir, "token"))
	creds, created, err := LoadCredentials(dir)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	if got := newPhoneTokens(dir, creds.Token).list(); len(got) != 0 {
		t.Fatalf("parents' phones = %+v, want none", got)
	}
	st := newCompanionStore(dir)
	if id, ok := st.lookup(l.Token); !ok || id != l.ID || st.public() != l.FamilyKey {
		t.Errorf("after unpairing: %q %v", id, ok)
	}
	if nv, _, err := st.sign(CompanionRules{Phone: l.ID}, time.Unix(0, 0)); err != nil || nv <= v {
		t.Errorf("version with the clock back = %d after %d, %v", nv, v, err)
	}

	key := filepath.Join(dir, "family.key")
	os.WriteFile(key, []byte("junk"), 0o600)
	st = newCompanionStore(dir)
	if _, _, err := st.sign(CompanionRules{Phone: l.ID}, f.now); err == nil {
		t.Error("signed without the family's key")
	}
	code, _, _ := st.code("alice", f.now)
	if _, _, err := st.link(code, "", "", "", f.now); err == nil {
		t.Error("linked another phone without the family's key")
	}
	if b, _ := os.ReadFile(key); string(b) != "junk" {
		t.Error("the damaged key was replaced")
	}
	// Failing to save a link leaves the code good for another try.
	st = newCompanionStore(t.TempDir())
	code, _, _ = st.code("alice", f.now)
	path := st.path
	st.path = filepath.Join(path, "missing", "x")
	if _, _, err := st.link(code, "", "", "", f.now); err == nil || len(st.list()) != 0 {
		t.Errorf("linked without saving: %v", err)
	}
	st.path = path
	if _, _, err := st.link(code, "", "", "", f.now); err != nil {
		t.Errorf("trying again: %v", err)
	}
}
