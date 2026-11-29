package api

import (
	"context"
	"encoding/json"
	"io"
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

	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
	"github.com/ascension-association/FLTR-appliance/internal/filter"
)

const (
	alicePhoneIP  = "192.168.1.10"
	alicePhoneMAC = "02:00:00:00:00:01" // alice's device in the fixture's rules
	otherIP       = "192.168.1.20"
)

type pageFixture struct {
	*fixture
	notified []string
	allows   string
}

func newPageFixture(t *testing.T) *pageFixture {
	f := &pageFixture{fixture: newFixture(t)}
	f.allows = filepath.Join(f.dir, "allows.json")
	f.srv.cfg.AllowFile = f.allows
	f.srv.requests.allowPath = f.allows
	f.srv.cfg.LookupMAC = func(ip netip.Addr) net.HardwareAddr {
		if ip.String() == alicePhoneIP {
			m, _ := net.ParseMAC(alicePhoneMAC)
			return m
		}
		return nil
	}
	f.srv.cfg.Notify = func(msg, id string) { f.notified = append(f.notified, msg+" #"+id) }
	f.srv.cfg.Protection = func() (Protection, []Event) {
		return Protection{State: "steering", Message: "FLTR is protecting the devices on your home network."}, nil
	}
	w, err := blocklog.Open(f.srv.cfg.BlockLog, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for _, e := range []blocklog.Entry{
		{Time: f.now.Add(-2 * time.Hour), Client: alicePhoneIP, MAC: alicePhoneMAC, Host: "www.bet365.com", Entry: "bet365.com", Reason: "blocklist", List: "HaGeZi Gambling", Category: "Gambling", User: "alice"},
		{Time: f.now.Add(-time.Hour), Client: alicePhoneIP, MAC: alicePhoneMAC, Host: "bet365.com", Entry: "bet365.com", Reason: "blocklist", List: "HaGeZi Gambling", Category: "Gambling", User: "alice"},
		{Time: f.now.Add(-30 * time.Minute), Client: alicePhoneIP, MAC: alicePhoneMAC, Class: "TLS.YouTube", Host: "www.youtube.com", Reason: "allowance_exhausted", User: "alice"},
		{Time: f.now.Add(-10 * time.Minute), Client: otherIP, Host: "secret-other.example", Entry: "secret-other.example", Reason: "blocklist", List: "OISD NSFW", Category: "Adult content"},
		{Time: f.now.Add(-30 * time.Hour), Client: alicePhoneIP, MAC: alicePhoneMAC, Host: "yesterday.example", Entry: "yesterday.example", Reason: "blocklist"},
	} {
		if err := w.Write(e); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// get loads the page as the device at ip, with host as the Host header.
func (f *pageFixture) get(ip, host, query string) (int, string) {
	f.t.Helper()
	r := httptest.NewRequest("GET", "/"+query, nil)
	return f.serve(r, ip, host)
}

func (f *pageFixture) post(ip string, form url.Values, header map[string]string) (int, string) {
	f.t.Helper()
	r := httptest.NewRequest("POST", "/request", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range header {
		r.Header.Set(k, v)
	}
	code, _ := f.serve(r, ip, "fltr.local")
	return code, r.Header.Get("x-location")
}

func (f *pageFixture) serve(r *http.Request, ip, host string) (int, string) {
	r.RemoteAddr = ip + ":50000"
	r.Host = host
	r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.ParseIP("192.168.1.1"), Port: 80}))
	w := httptest.NewRecorder()
	f.srv.PageHandler().ServeHTTP(w, r)
	if loc := w.Header().Get("Location"); loc != "" {
		r.Header.Set("x-location", loc)
	}
	b, _ := io.ReadAll(w.Body)
	return w.Code, string(b)
}

func (f *pageFixture) token(ip string) string {
	return f.srv.pageToken(netip.MustParseAddr(ip))
}

func TestPageGuards(t *testing.T) {
	f := newPageFixture(t)
	for host, want := range map[string]int{
		"my.fltr.us":         http.StatusOK,
		"MY.FLTR.US.":        http.StatusOK,
		"fltr.us":            http.StatusMisdirectedRequest, // the project's real site
		"www.fltr.us":        http.StatusMisdirectedRequest,
		"fltr.home":          http.StatusOK,
		"FLTR.Home.":         http.StatusOK,
		"fltr.internal":      http.StatusOK,
		"fltr.local":         http.StatusOK,
		"FLTR.local.":        http.StatusOK,
		"fltr.home.evil.io":  http.StatusMisdirectedRequest,
		"192.168.1.1":        http.StatusOK, // the address it was reached on
		"192.168.1.1:80":     http.StatusOK,
		"evil.example":       http.StatusMisdirectedRequest, // DNS rebinding
		"192.168.1.99":       http.StatusMisdirectedRequest,
		"fltr.local.evil.io": http.StatusMisdirectedRequest,
	} {
		if code, _ := f.get(alicePhoneIP, host, ""); code != want {
			t.Errorf("Host %q: %d, want %d", host, code, want)
		}
	}
	if _, body := f.get(alicePhoneIP, "evil.example", ""); !strings.Contains(body, "http://my.fltr.us/") {
		t.Errorf("wrong host should point to http://my.fltr.us/: %q", body)
	}
	form := url.Values{"token": {f.token(alicePhoneIP)}, "kind": {"site"}, "host": {"www.bet365.com"}}
	if code, _ := f.post(alicePhoneIP, form, map[string]string{"Origin": "http://evil.example"}); code != http.StatusForbidden {
		t.Errorf("cross-site post: %d", code)
	}
	if code, _ := f.post(alicePhoneIP, form, map[string]string{"Sec-Fetch-Site": "cross-site"}); code != http.StatusForbidden {
		t.Errorf("cross-site fetch: %d", code)
	}
	r := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req.Host = "fltr.local"
	f.srv.PageHandler().ServeHTTP(r, req)
	if csp := r.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("CSP = %q", csp)
	}
}

func TestPageShowsOnlyThisDevice(t *testing.T) {
	f := newPageFixture(t)
	code, body := f.get(alicePhoneIP, "fltr.local", "")
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	for _, want := range []string{
		"Network protection: active", "Belongs to alice", ">bet365.com<", "Gambling", "on the HaGeZi Gambling list",
		"(2 times)", "YouTube", "Out of screen time", "Ask to unblock", "Ask for more time", "Screen time today",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	for _, not := range []string{"secret-other.example", "yesterday.example", "token=" + f.token(otherIP)} {
		if strings.Contains(body, not) {
			t.Errorf("page shows %q", not)
		}
	}
	_, other := f.get(otherIP, "fltr.local", "")
	if !strings.Contains(other, "secret-other.example") || strings.Contains(other, "bet365") || strings.Contains(other, "Screen time today") {
		t.Error("the other device's page shows the wrong things")
	}
	if !strings.Contains(other, "Not set up for anyone") {
		t.Error("an unassigned device isn't told so")
	}
	// Adult content can't be allowed, so the page doesn't offer to ask.
	if strings.Contains(other, "Ask to unblock") {
		t.Error("the page offers to ask to unblock adult content")
	}
	adult := url.Values{"token": {f.token(otherIP)}, "kind": {"site"}, "host": {"secret-other.example"}}
	if _, loc := f.post(otherIP, adult, nil); loc != "/?n=unknown" {
		t.Errorf("asking to unblock adult content: redirect %q, want /?n=unknown", loc)
	}
	if len(f.srv.requests.list()) != 0 {
		t.Error("a request for adult content was stored")
	}

	f.srv.cfg.Protection = func() (Protection, []Event) {
		return Protection{State: "waiting", Message: "FLTR isn't protecting your home network."}, nil
	}
	if _, body := f.get(otherIP, "fltr.local", ""); !strings.Contains(body, "Network protection: not active") {
		t.Error("not protecting, but the page says it is")
	}
}

func TestPageRequests(t *testing.T) {
	f := newPageFixture(t)
	site := url.Values{"token": {f.token(alicePhoneIP)}, "kind": {"site"}, "host": {"www.bet365.com"}, "message": {"  history\nhomework \x00"}}

	if _, loc := f.post(alicePhoneIP, url.Values{"token": {"nope"}, "kind": {"site"}, "host": {"www.bet365.com"}}, nil); loc != "/?n=token" {
		t.Errorf("bad token: %q", loc)
	}
	if _, loc := f.post(otherIP, site, nil); loc != "/?n=token" {
		t.Errorf("another device's token: %q", loc)
	}
	if _, loc := f.post(alicePhoneIP, url.Values{"token": site["token"], "kind": {"site"}, "host": {"youtube.com"}}, nil); loc != "/?n=unknown" {
		t.Errorf("a site that wasn't blocked: %q", loc)
	}
	if _, loc := f.post(alicePhoneIP, site, nil); loc != "/?n=sent-site" {
		t.Fatalf("site request: %q", loc)
	}
	if _, loc := f.post(alicePhoneIP, site, nil); loc != "/?n=already" {
		t.Errorf("asked twice: %q", loc)
	}
	if len(f.notified) != 1 || !strings.HasPrefix(f.notified[0], "Alice asks to unblock bet365.com (Gambling): “history homework”") {
		t.Errorf("notified = %q", f.notified)
	}

	var reqs []Request
	f.do("GET", "/api/v1/requests", "", &reqs)
	if len(reqs) != 1 {
		t.Fatalf("requests = %+v", reqs)
	}
	r := reqs[0]
	if r.Kind != RequestSite || r.Domain != "bet365.com" || r.User != "alice" || r.MAC != alicePhoneMAC || r.Blocked != 2 ||
		r.List != "HaGeZi Gambling" || r.Status != StatusPending || r.Message != "history homework" {
		t.Errorf("request = %+v", r)
	}
	if !strings.HasSuffix(f.notified[0], "#"+r.ID) {
		t.Errorf("notification doesn't name the request: %q", f.notified[0])
	}
	if _, body := f.get(alicePhoneIP, "fltr.local", ""); !strings.Contains(body, "waiting for a parent") {
		t.Error("page doesn't show the pending request")
	}

	// The parent allows it for an hour: network protection lets the phone
	// look it up, at its current address.
	if code := f.do("POST", "/api/v1/requests/"+r.ID, `{"decision":"allow_time"}`, nil); code != http.StatusBadRequest {
		t.Errorf("unknown decision: %d", code)
	}
	var got Request
	if code := f.do("POST", "/api/v1/requests/"+r.ID, `{"decision":"allow_hour"}`, &got); code != http.StatusOK || got.Status != StatusAllowed || got.Until == nil {
		t.Fatalf("allow: %d %+v", code, got)
	}
	if a := readAllows(t, f.allows); len(a) != 1 || a[0].Domain != "bet365.com" || len(a[0].Clients) != 1 ||
		a[0].Clients[0].String() != alicePhoneIP || a[0].Until == nil || !a[0].Until.Equal(f.now.Add(time.Hour)) {
		t.Errorf("allow file = %+v, want bet365.com for the phone for an hour", a)
	}
	if code := f.do("POST", "/api/v1/requests/"+r.ID, `{"decision":"allow_always"}`, nil); code != http.StatusConflict {
		t.Errorf("deciding twice: %d", code)
	}
	if _, body := f.get(alicePhoneIP, "fltr.local", ""); !strings.Contains(body, "A parent allowed it until") {
		t.Error("page doesn't show the allow")
	}

	// The phone gets a new address; the allow follows its MAC address.
	mac, _ := net.ParseMAC(alicePhoneMAC)
	f.srv.Seen(netip.MustParseAddr("192.168.1.77"), mac, "", "", "", f.now)
	f.srv.SyncAllows()
	if a := readAllows(t, f.allows); len(a) != 1 || a[0].Clients[0].String() != "192.168.1.77" {
		t.Errorf("the allow didn't follow the new address: %+v", a)
	}
	// Once it expires, it's dropped.
	f.now = f.now.Add(2 * time.Hour)
	f.srv.SyncAllows()
	if a := readAllows(t, f.allows); len(a) != 0 {
		t.Errorf("expired allow kept: %+v", a)
	}
	f.now = f.now.Add(-2 * time.Hour)
	f.srv.SyncAllows()
	// Taking it back empties the file.
	if code := f.do("POST", "/api/v1/requests/"+r.ID, `{"decision":"deny"}`, &got); code != http.StatusOK || got.Status != StatusDenied {
		t.Errorf("take back: %d %+v", code, got)
	}
	if b, _ := os.ReadFile(f.allows); strings.TrimSpace(string(b)) != "[]" {
		t.Errorf("allow file after deny = %s", b)
	}
	// Allowing and taking back are both on record.
	var trail []string
	for _, e := range f.audits {
		trail = append(trail, e.Change+": "+e.Detail)
	}
	want := []string{
		"site_allowed: allowed bet365.com on alice's " + alicePhoneIP + " for an hour",
		"site_disallowed: took back bet365.com on alice's " + alicePhoneIP,
	}
	if !slices.Equal(trail, want) {
		t.Errorf("audit trail = %q, want %q", trail, want)
	}
}

func TestPageTimeRequest(t *testing.T) {
	f := newPageFixture(t)
	form := url.Values{"token": {f.token(alicePhoneIP)}, "kind": {"time"}, "minutes": {"30"}}
	if _, loc := f.post(otherIP, url.Values{"token": {f.token(otherIP)}, "kind": {"time"}, "minutes": {"30"}}, nil); loc != "/?n=nouser" {
		t.Errorf("unassigned device: %q", loc)
	}
	if _, loc := f.post(alicePhoneIP, url.Values{"token": form["token"], "kind": {"time"}, "minutes": {"600"}}, nil); loc != "/?n=bad" {
		t.Errorf("600 minutes: %q", loc)
	}
	if _, loc := f.post(alicePhoneIP, form, nil); loc != "/?n=sent-time" {
		t.Fatalf("time request: %q", loc)
	}
	var reqs []Request
	f.do("GET", "/api/v1/requests", "", &reqs)
	before := userRemaining(f, "alice")
	if code := f.do("POST", "/api/v1/requests/"+reqs[0].ID, `{"decision":"allow"}`, nil); code != http.StatusOK {
		t.Fatalf("allow: %d", code)
	}
	if got := userRemaining(f, "alice"); got != before+1800 {
		t.Errorf("remaining %d, want %d", got, before+1800)
	}
	if _, body := f.get(alicePhoneIP, "fltr.local", ""); !strings.Contains(body, "A parent gave you 30 more minutes") {
		t.Error("page doesn't show the extra time")
	}
}

func userRemaining(f *pageFixture, name string) int64 {
	var u User
	f.do("GET", "/api/v1/users/"+name, "", &u)
	return u.RemainingSeconds
}

func TestPageRequestLimit(t *testing.T) {
	f := newPageFixture(t)
	for i := range requestsPerDay {
		f.srv.requests.add(Request{ID: newRequestID(), Time: f.now.Add(-time.Duration(i) * time.Minute), IP: alicePhoneIP, MAC: alicePhoneMAC, Kind: RequestSite, Status: StatusDenied, Domain: "x.example"})
	}
	form := url.Values{"token": {f.token(alicePhoneIP)}, "kind": {"site"}, "host": {"www.bet365.com"}}
	if _, loc := f.post(alicePhoneIP, form, nil); loc != "/?n=limit" {
		t.Errorf("over the limit: %q", loc)
	}
	if _, body := f.get(alicePhoneIP, "fltr.local", "?n=limit"); !strings.Contains(body, "asked for a lot today") {
		t.Error("no notice for the limit")
	}
	if _, body := f.get(alicePhoneIP, "fltr.local", "?n=<script>"); strings.Contains(body, "<script>") {
		t.Error("the notice echoes the query")
	}
}

func TestRequestsPersist(t *testing.T) {
	dir := t.TempDir()
	st := newRequestStore(filepath.Join(dir, "requests.json"), "")
	for i := range maxRequests + 5 {
		status := StatusDenied
		if i == 0 {
			status = StatusPending // the oldest, but pending: kept
		}
		st.add(Request{ID: string(rune('a' + i%26)), Time: time.Unix(int64(i), 0), Status: status})
	}
	st2 := newRequestStore(filepath.Join(dir, "requests.json"), "")
	rs := st2.list()
	if len(rs) != maxRequests || rs[len(rs)-1].Status != StatusPending {
		t.Errorf("kept %d, oldest %+v", len(rs), rs[len(rs)-1])
	}
	b, _ := os.ReadFile(filepath.Join(dir, "requests.json"))
	var raw []map[string]any
	if json.Unmarshal(b, &raw) != nil {
		t.Error("requests.json isn't JSON")
	}
}

func TestCleanMessageAndDurations(t *testing.T) {
	if got := cleanMessage("  a\n\tb \x07c  "); got != "a b c" {
		t.Errorf("cleanMessage = %q", got)
	}
	if got := cleanMessage(strings.Repeat("é", 400)); len([]rune(got)) != maxMessage {
		t.Errorf("long message kept %d characters", len([]rune(got)))
	}
	for d, want := range map[time.Duration]string{
		30 * time.Second: "less than a minute", 45 * time.Minute: "45 minutes", time.Hour: "1 hour",
		125 * time.Minute: "2 hours 5 minutes", 72 * time.Hour: "3 days",
	} {
		if got := friendlyDuration(d); got != want {
			t.Errorf("friendlyDuration(%v) = %q, want %q", d, got, want)
		}
	}
}

func readAllows(t *testing.T, path string) []filter.DeviceAllow {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var a []filter.DeviceAllow
	if err := json.Unmarshal(b, &a); err != nil {
		t.Fatal(err)
	}
	return a
}
