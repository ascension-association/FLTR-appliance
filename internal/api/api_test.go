package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
	"github.com/ascension-association/FLTR-appliance/internal/devinfo"
	"github.com/ascension-association/FLTR-appliance/internal/policy"
	"github.com/ascension-association/FLTR-appliance/internal/quota"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
	"github.com/libp2p/go-libp2p/core/peer"
)

const rules = `
mac 02:00:00:00:00:01 user=alice allow=2h
ip  192.168.1.0/24
`

type fixture struct {
	t     *testing.T
	srv   *Server
	token string // a paired phone's
	// setup is the appliance's token, which only pairs a phone.
	setup   string
	phoneID string // the paired phone whose token is token
	dir     string
	now     time.Time
	// protocols is the list SetProtocols last put into effect.
	protocols []string
	// audits are the changes recorded (Config.Audit).
	audits []blocklog.Entry
	// tz is the timezone SetTimeZone last put into effect.
	tz string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	creds, created, err := LoadCredentials(filepath.Join(dir, "api"))
	if err != nil || !created {
		t.Fatalf("LoadCredentials = %v, %v", created, err)
	}
	f := &fixture{t: t, token: creds.Token, dir: dir, now: time.Date(2026, 10, 12, 15, 0, 0, 0, time.UTC)}

	build := func(s *settings.Settings) (*policy.Policy, error) {
		var b policy.Builder
		b.SetToday(func() time.Weekday { return f.now.Weekday() })
		if err := s.Apply(&b); err != nil {
			return nil, err
		}
		if err := b.Parse(strings.NewReader(rules)); err != nil {
			return nil, err
		}
		return b.Policy(), nil
	}
	var pol atomic.Pointer[policy.Policy]
	p, _ := build(&settings.Settings{})
	pol.Store(p)

	tr := quota.New(quota.Config{Location: time.UTC, Interval: time.Minute})
	f.srv = New(Config{
		Credentials:  creds,
		SettingsPath: filepath.Join(dir, "api", "settings.json"),
		Tracker:      tr,
		Policy:       pol.Load,
		Apply: func(s *settings.Settings) error {
			p, err := build(s)
			if err == nil {
				pol.Store(p)
			}
			return err
		},
		Status: func() Status {
			return Status{Mode: "queue", FailClosed: true, Protocols: []string{"YouTube"}, Started: f.now.Add(-time.Hour)}
		},
		BlockLog: filepath.Join(dir, "blocks.jsonl"),
		Home:     testHome().Contains,
		Now:      func() time.Time { return f.now },
		AutoPair: true,
		Name:     "fltr-test",
		Catalog: []ProtocolInfo{
			{Name: "YouTube", Category: "Media"}, {Name: "YouTubeUpload", Category: "Media"},
			{Name: "YouTubeKids", Category: "Children"}, {Name: "Facebook", Category: "SocialNetwork"},
		},
		DefaultProtocols: []string{"YouTube", "YouTubeUpload", "YouTubeKids"},
		Audit:            func(e blocklog.Entry) { f.audits = append(f.audits, e) },
		SetTimeZone:      func(name string) error { f.tz = name; return nil },
		SetProtocols: func(list []string) error {
			for _, p := range list {
				switch strings.ToLower(p) {
				case "youtube", "youtubeupload", "youtubekids", "facebook", "category:media", "category:socialnetwork":
				default:
					return fmt.Errorf("unknown nDPI protocol %q", p)
				}
			}
			f.protocols = slices.Clone(list)
			return nil
		},
	})
	ph, tok, err := f.srv.apps.add("Test phone", f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.token, f.setup, f.phoneID = tok, creds.Token, ph.ID
	return f
}

// do sends a request with the phone's token and decodes the JSON response into out.
func (f *fixture) do(method, path, body string, out any) int {
	f.t.Helper()
	return f.doAs(f.token, method, path, body, out)
}

// doAs is do with another token.
func (f *fixture) doAs(token, method, path, body string, out any) int {
	f.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "192.168.1.50:40000"
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(w, r)
	if out != nil && w.Code < 300 {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			f.t.Fatalf("%s %s: %v in %q", method, path, err, w.Body)
		}
	}
	return w.Code
}

func TestAuth(t *testing.T) {
	f := newFixture(t)
	if code := f.do("GET", "/api/v1/status", "", nil); code != http.StatusOK {
		t.Fatalf("with token: %d", code)
	}
	bad := func(remote string) int {
		r := httptest.NewRequest("GET", "/api/v1/status", nil)
		r.RemoteAddr = remote
		r.Header.Set("Authorization", "Bearer nope")
		w := httptest.NewRecorder()
		f.srv.Handler().ServeHTTP(w, r)
		return w.Code
	}
	for i := range maxFails {
		if code := bad("192.168.1.66:1234"); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d, want 401", i, code)
		}
	}
	if code := bad("192.168.1.66:1234"); code != http.StatusTooManyRequests {
		t.Fatalf("after %d failures: %d, want 429", maxFails, code)
	}
	if code := bad("192.168.1.67:1234"); code != http.StatusUnauthorized {
		t.Fatalf("other address: %d, want 401", code)
	}
	for _, remote := range []string{"203.0.113.5:1234", "100.64.0.5:1234", "[2001:db8::1]:1234", "192.168.0.9:1234"} {
		r := httptest.NewRequest("GET", "/api/v1/status", nil)
		r.RemoteAddr = remote
		r.Header.Set("Authorization", "Bearer "+f.token)
		w := httptest.NewRecorder()
		f.srv.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Errorf("from %s with token: %d, want 403", remote, w.Code)
		}
	}
	f.now = f.now.Add(2 * time.Minute)
	if code := bad("192.168.1.66:1234"); code != http.StatusUnauthorized {
		t.Fatalf("a minute later: %d, want 401", code)
	}
}

func TestStatus(t *testing.T) {
	f := newFixture(t)
	var st struct {
		Mode          string         `json:"mode"`
		UptimeSeconds int64          `json:"uptime_seconds"`
		NextReset     time.Time      `json:"next_reset"`
		Rules         map[string]int `json:"rules"`
		Users         int            `json:"users"`
	}
	f.do("GET", "/api/v1/status", "", &st)
	if st.Mode != "queue" || st.UptimeSeconds != 3600 || st.Rules["ip"] != 1 || st.Rules["mac"] != 1 || st.Users != 1 ||
		!st.NextReset.Equal(time.Date(2026, 10, 13, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("status = %+v", st)
	}
}

func TestStatusApplianceUptime(t *testing.T) {
	f := newFixture(t)
	var raw map[string]any
	f.do("GET", "/api/v1/status", "", &raw)
	if _, ok := raw["appliance_uptime_seconds"]; ok {
		t.Errorf("appliance_uptime_seconds = %v while unknown, want it left out", raw["appliance_uptime_seconds"])
	}

	status := f.srv.cfg.Status
	f.srv.cfg.Status = func() Status {
		st := status()
		st.SystemUptime = 26*time.Hour + 1500*time.Millisecond // on since yesterday; fltr restarted an hour ago
		return st
	}
	var st struct {
		UptimeSeconds          int64 `json:"uptime_seconds"`
		ApplianceUptimeSeconds int64 `json:"appliance_uptime_seconds"`
	}
	f.do("GET", "/api/v1/status", "", &st)
	if st.UptimeSeconds != 3600 || st.ApplianceUptimeSeconds != 26*3600+1 {
		t.Errorf("status = %+v, want fltr up 3600s and the appliance %ds", st, 26*3600+1)
	}
}

func TestDevicesRouter(t *testing.T) {
	f := newFixture(t)
	gwMAC, _ := net.ParseMAC("02:00:00:00:00:fe")
	f.srv.cfg.Gateway = func() (netip.Addr, net.HardwareAddr) { return netip.MustParseAddr("192.168.1.1"), gwMAC }
	other, _ := net.ParseMAC("02:00:00:00:00:01")
	f.srv.Seen(netip.MustParseAddr("192.168.1.1"), nil, "", "", "", f.now)
	f.srv.Seen(netip.MustParseAddr("192.168.1.254"), gwMAC, "", "", "", f.now.Add(time.Second)) // the router's other address
	f.srv.Seen(netip.MustParseAddr("192.168.1.10"), other, "", "", "", f.now.Add(2*time.Second))
	var ds []Device
	f.do("GET", "/api/v1/devices", "", &ds)
	got := map[string]bool{}
	for _, d := range ds {
		got[d.IP] = d.Router
	}
	if len(ds) != 3 || !got["192.168.1.1"] || !got["192.168.1.254"] || got["192.168.1.10"] {
		t.Errorf("router flags = %v", got)
	}
}

func TestStatusProtection(t *testing.T) {
	f := newFixture(t)
	var st struct {
		Protection *Protection `json:"protection"`
		Events     []Event     `json:"events"`
	}
	f.do("GET", "/api/v1/status", "", &st)
	if st.Protection != nil || st.Events == nil || len(st.Events) != 0 {
		t.Errorf("without Config.Protection: %+v", st)
	}

	from := f.now.Add(-3 * time.Hour)
	f.srv.cfg.Protection = func() (Protection, []Event) {
		return Protection{State: "steering", Since: f.now.Add(-time.Hour), Message: "ok"},
			[]Event{{ID: 2, Kind: "offline", From: &from, To: &f.now}, {ID: 1, Kind: "router_side"}}
	}
	mac, _ := net.ParseMAC("02:00:00:00:00:01")
	f.srv.Seen(netip.MustParseAddr("192.168.1.10"), mac, "", "", "", f.now.Add(-time.Minute))
	f.srv.Seen(netip.MustParseAddr("192.168.1.11"), nil, "", "", "", f.now.Add(-activeWindow))
	f.do("GET", "/api/v1/status", "", &st)
	if st.Protection == nil || st.Protection.State != "steering" || st.Protection.DevicesActive != 1 {
		t.Errorf("protection = %+v", st.Protection)
	}
	if len(st.Events) != 2 || st.Events[0].ID != 2 || st.Events[0].From == nil || !st.Events[0].From.Equal(from) || st.Events[1].From != nil {
		t.Errorf("events = %+v", st.Events)
	}
}

func TestUsers(t *testing.T) {
	f := newFixture(t)

	// bob is new: one device and no allowance (always blocked).
	var u User
	if code := f.do("PUT", "/api/v1/users/bob", `{"allowance_seconds":0,"devices":[{"type":"ip","value":"192.168.1.40"},{"type":"mac","value":"02:00:00:00:00:0B"}]}`, &u); code != http.StatusOK {
		t.Fatalf("PUT bob: %d", code)
	}
	if u.Name != "bob" || !u.Managed || u.AllowanceSeconds != 0 || len(u.Devices) != 2 ||
		u.Devices[0] != (UserDevice{"ip", "192.168.1.40/32", "settings", ""}) || u.Devices[1].Value != "02:00:00:00:00:0b" {
		t.Fatalf("bob = %+v", u)
	}
	// The app's device rule comes before the rules file's subnet rule.
	if m, _ := f.srv.cfg.Policy().Match(netip.MustParseAddr("192.168.1.40"), nil, ""); m.User != "bob" {
		t.Errorf("192.168.1.40 matches %+v, want bob", m)
	}

	// alice comes from the rules file; the app overrides her allowance and
	// adds a device.
	f.do("PUT", "/api/v1/users/alice", `{"allowance_seconds":3600,"devices":[{"type":"ip","value":"192.168.1.23"}]}`, &u)
	if u.AllowanceSeconds != 3600 || u.RemainingSeconds != 3600 || len(u.Devices) != 2 ||
		u.Devices[0].Source != "settings" || u.Devices[1] != (UserDevice{"mac", "02:00:00:00:00:01", "rules", ""}) {
		t.Fatalf("alice = %+v", u)
	}

	var us []User
	f.do("GET", "/api/v1/users", "", &us)
	if len(us) != 2 || us[0].Name != "alice" || us[1].Name != "bob" {
		t.Fatalf("users = %+v", us)
	}
	saved, _ := settings.Load(f.srv.cfg.SettingsPath)
	if len(saved.Users) != 2 || *saved.Users["alice"].AllowanceSeconds != 3600 {
		t.Errorf("settings file = %+v", saved)
	}

	for _, body := range []string{
		`{"allowance_seconds":90000}`,
		`{"devices":[{"type":"ja4","value":"t13*"}]}`,
		`{"devices":[{"type":"ip","value":"999.1.1.1"}]}`,
		`{}`,
		`{"allowance":3600}`,
		`not json`,
	} {
		if code := f.do("PUT", "/api/v1/users/carol", body, nil); code != http.StatusBadRequest {
			t.Errorf("PUT carol %s: %d, want 400", body, code)
		}
	}
	if code := f.do("PUT", "/api/v1/users/a%2Fb", `{"allowance_seconds":60}`, nil); code != http.StatusBadRequest {
		t.Errorf("PUT bad name: %d, want 400", code)
	}

	// Deleting alice's settings leaves her rules-file definition.
	if code := f.do("DELETE", "/api/v1/users/alice", "", nil); code != http.StatusNoContent {
		t.Fatalf("DELETE alice: %d", code)
	}
	f.do("GET", "/api/v1/users/alice", "", &u)
	if u.Managed || u.AllowanceSeconds != 7200 || len(u.Devices) != 1 {
		t.Errorf("alice after delete = %+v", u)
	}
	if code := f.do("DELETE", "/api/v1/users/alice", "", nil); code != http.StatusNotFound {
		t.Errorf("DELETE alice again: %d, want 404", code)
	}
	if code := f.do("GET", "/api/v1/users/zed", "", nil); code != http.StatusNotFound {
		t.Errorf("GET zed: %d, want 404", code)
	}
}

func TestExtraAndPause(t *testing.T) {
	f := newFixture(t)
	var u User
	if code := f.do("POST", "/api/v1/users/alice/extra", `{"seconds":1800}`, &u); code != http.StatusOK {
		t.Fatalf("extra: %d", code)
	}
	if u.ExtraSeconds != 1800 || u.RemainingSeconds != 7200+1800 {
		t.Fatalf("after extra: %+v", u)
	}
	f.do("PUT", "/api/v1/users/alice/pause", "", &u)
	if !u.Paused || u.RemainingSeconds != 0 {
		t.Fatalf("paused: %+v", u)
	}
	f.do("DELETE", "/api/v1/users/alice/pause", "", &u)
	if u.Paused || u.RemainingSeconds != 9000 {
		t.Fatalf("resumed: %+v", u)
	}
	// Extra time is for today only.
	f.now = f.now.Add(24 * time.Hour)
	f.do("GET", "/api/v1/users/alice", "", &u)
	if u.ExtraSeconds != 0 || u.RemainingSeconds != 7200 {
		t.Fatalf("next day: %+v", u)
	}

	if code := f.do("POST", "/api/v1/users/zed/extra", `{"seconds":60}`, nil); code != http.StatusNotFound {
		t.Errorf("extra for unknown user: %d, want 404", code)
	}
	if code := f.do("POST", "/api/v1/users/alice/extra", `{"seconds":0}`, nil); code != http.StatusBadRequest {
		t.Errorf("zero extra: %d, want 400", code)
	}
}

func TestDevices(t *testing.T) {
	f := newFixture(t)
	mac, _ := net.ParseMAC("02:00:00:00:00:01")
	f.srv.Seen(netip.MustParseAddr("192.168.1.10"), mac, "Chrome", "t13d_x_y", "www.youtube.com", f.now)
	f.srv.Seen(netip.MustParseAddr("192.168.1.10"), mac, "", "", "dns.google", f.now.Add(time.Second))
	home := f.srv.cfg.Home
	f.srv.cfg.Home = func(ip netip.Addr) bool { return home(ip) || ip.String() == "10.9.9.9" }
	f.srv.Seen(netip.MustParseAddr("10.9.9.9"), nil, "", "", "", f.now.Add(2*time.Second))
	// A server on the internet, first seen by its reply (steering started
	// mid-conversation): not a device.
	router, _ := net.ParseMAC("74:da:88:1c:a4:20")
	f.srv.Seen(netip.MustParseAddr("8.8.8.8"), router, "", "", "api.github.com", f.now.Add(3*time.Second))

	var ds []Device
	f.do("GET", "/api/v1/devices", "", &ds)
	if len(ds) != 2 {
		t.Fatalf("devices = %+v", ds)
	}
	if ds[0].IP != "10.9.9.9" || ds[0].User != "" || ds[0].Rule != "" {
		t.Errorf("newest device = %+v", ds[0])
	}
	if d := ds[1]; d.MAC != "02:00:00:00:00:01" || d.Label != "Chrome" || d.Host != "dns.google" || d.User != "alice" {
		t.Errorf("alice's phone = %+v", d)
	}
}

func TestDevicesInfo(t *testing.T) {
	f := newFixture(t)
	f.srv.cfg.DeviceInfo = func(mac net.HardwareAddr, ip netip.Addr) devinfo.Info {
		if mac.String() != "f0:18:98:00:00:01" || ip != netip.MustParseAddr("192.168.1.12") {
			return devinfo.Info{}
		}
		return devinfo.Info{Manufacturer: "Apple", Model: "iPhone15,2", Hostname: "Bens-iPhone", Name: "Ben's iPhone", OS: "Apple", DHCPParams: "1,121,3"}
	}
	mac, _ := net.ParseMAC("f0:18:98:00:00:01")
	f.srv.Seen(netip.MustParseAddr("192.168.1.12"), mac, "", "", "", f.now)
	var ds []map[string]any
	f.do("GET", "/api/v1/devices", "", &ds)
	if len(ds) != 1 {
		t.Fatalf("devices = %+v", ds)
	}
	for k, want := range map[string]any{"manufacturer": "Apple", "model": "iPhone15,2", "hostname": "Bens-iPhone",
		"device_name": "Ben's iPhone", "os": "Apple", "dhcp_fingerprint": "1,121,3"} {
		if ds[0][k] != want {
			t.Errorf("%s = %v, want %v", k, ds[0][k], want)
		}
	}
	if _, ok := ds[0]["private_mac"]; ok {
		t.Error("private_mac present for a vendor address")
	}
}

func TestBlocks(t *testing.T) {
	f := newFixture(t)
	w, err := blocklog.Open(f.srv.cfg.BlockLog, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		e := blocklog.Entry{Time: f.now.Add(time.Duration(i) * time.Minute), Client: "192.168.1.10", Class: "TLS.YouTube"}
		if i%2 == 0 {
			e.User = "alice"
		}
		w.Write(e)
	}
	w.Close()

	var es []blocklog.Entry
	f.do("GET", "/api/v1/blocks", "", &es)
	if len(es) != 5 {
		t.Fatalf("all: %d entries", len(es))
	}
	q := url.Values{"since": {f.now.Add(time.Minute).Format(time.RFC3339)}, "user": {"alice"}}
	f.do("GET", "/api/v1/blocks?"+q.Encode(), "", &es)
	if len(es) != 2 || !es[0].Time.Equal(f.now.Add(2*time.Minute)) {
		t.Fatalf("since+user: %+v", es)
	}
	f.do("GET", "/api/v1/blocks?limit=2", "", &es)
	if len(es) != 2 || !es[1].Time.Equal(f.now.Add(4*time.Minute)) {
		t.Fatalf("limit: %+v", es)
	}
	if code := f.do("GET", "/api/v1/blocks?limit=0", "", nil); code != http.StatusBadRequest {
		t.Errorf("limit=0: %d", code)
	}
	os.Remove(f.srv.cfg.BlockLog)
	f.do("GET", "/api/v1/blocks", "", &es)
	if len(es) != 0 {
		t.Errorf("no log: %+v", es)
	}
}

// TestBlocksRange pages back through a time range that spans many chunks and
// the rotated log.
func TestBlocksRange(t *testing.T) {
	f := newFixture(t)
	w, err := blocklog.Open(f.srv.cfg.BlockLog, 700<<10)
	if err != nil {
		t.Fatal(err)
	}
	const n = 5000 // about 1.1 MB, so rotated once
	at := func(i int) time.Time { return f.now.Add(time.Duration(i) * time.Minute) }
	for i := range n {
		w.Write(blocklog.Entry{Time: at(i), Client: "192.168.1.10", Class: "DNS", Host: strings.Repeat("x", i%90) + ".example"})
	}
	w.Close()
	if _, err := os.Stat(f.srv.cfg.BlockLog + ".1"); err != nil {
		t.Fatal("the log didn't rotate")
	}
	since, until := at(1000), at(4500)
	var all []blocklog.Entry
	for {
		var page []blocklog.Entry
		q := url.Values{"since": {since.Format(time.RFC3339Nano)}, "until": {until.Format(time.RFC3339Nano)}, "limit": {"1000"}}
		if code := f.do("GET", "/api/v1/blocks?"+q.Encode(), "", &page); code != http.StatusOK {
			t.Fatalf("status %d", code)
		}
		all = append(page, all...)
		if len(page) < 1000 {
			break
		}
		until = page[0].Time
	}
	if len(all) != 3499 {
		t.Fatalf("%d entries, want 3499", len(all))
	}
	for i, e := range all {
		if !e.Time.Equal(at(1001 + i)) {
			t.Fatalf("entry %d at %s, want %s", i, e.Time, at(1001+i))
		}
	}
	// The clock was wrong for a while: what's behind those entries still counts.
	os.Remove(f.srv.cfg.BlockLog + ".1")
	os.Remove(f.srv.cfg.BlockLog)
	if w, err = blocklog.Open(f.srv.cfg.BlockLog, 0); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{2000, -9000, -8999, 2001} {
		w.Write(blocklog.Entry{Time: at(i), Client: "192.168.1.10", Class: "DNS"})
	}
	w.Close()
	var es []blocklog.Entry
	f.do("GET", "/api/v1/blocks?"+url.Values{"since": {since.Format(time.RFC3339)}}.Encode(), "", &es)
	if len(es) != 2 {
		t.Errorf("around a wrong clock: %d entries, want 2", len(es))
	}
	if code := f.do("GET", "/api/v1/blocks?until=yesterday", "", nil); code != http.StatusBadRequest {
		t.Errorf("until=yesterday: %d", code)
	}
}

// TestCredentialsDamaged: files left empty by a power cut, as happened to a
// appliance rebooted soon after a factory reset, must not keep fltr from
// starting. LoadCredentials replaces them and opens pairing, as after a
// reset; files it can use are kept.
func TestCredentialsDamaged(t *testing.T) {
	for _, tc := range []struct {
		name             string
		empty            []string // files emptied after the first load
		newToken, newPin bool
	}{
		{"all empty", []string{"token", "cert.pem", "key.pem"}, true, true},
		{"token empty", []string{"token"}, true, false},
		{"cert empty", []string{"cert.pem"}, false, true},
		{"key empty", []string{"key.pem"}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			c1, _, err := LoadCredentials(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := c1.closePairing(); err != nil {
				t.Fatal(err)
			}
			for _, f := range tc.empty {
				if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			c2, created, err := LoadCredentials(dir)
			if err != nil {
				t.Fatalf("LoadCredentials with %v empty: %v", tc.empty, err)
			}
			if created != tc.newToken || (c2.Token != c1.Token) != tc.newToken {
				t.Errorf("created=%v, token changed=%v; want %v", created, c2.Token != c1.Token, tc.newToken)
			}
			if c2.PairOpen() != tc.newToken {
				t.Errorf("PairOpen = %v, want %v", c2.PairOpen(), tc.newToken)
			}
			if (c2.Pin != c1.Pin) != tc.newPin {
				t.Errorf("pin changed=%v, want %v", c2.Pin != c1.Pin, tc.newPin)
			}
			// What was made survives as is.
			c3, created, err := LoadCredentials(dir)
			if err != nil || created || c3.Token != c2.Token || c3.Pin != c2.Pin {
				t.Errorf("reload: created=%v err=%v; token/pin changed", created, err)
			}
		})
	}
	// A short token (not one fltr made) is replaced too.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte("abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, created, err := LoadCredentials(dir); err != nil || !created || len(c.Token) != 64 {
		t.Errorf("short token: created=%v err=%v", created, err)
	}
}

// TestCredentialsP384: the certificate's key is P-384, and one with
// another key (such as a P-256 one from before) is replaced.
func TestCredentialsP384(t *testing.T) {
	dir := t.TempDir()
	c, _, err := LoadCredentials(dir)
	if err != nil {
		t.Fatal(err)
	}
	curve := func(cert tls.Certificate) string {
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return leaf.PublicKey.(*ecdsa.PublicKey).Curve.Params().Name
	}
	if got := curve(c.Cert); got != "P-384" {
		t.Fatalf("new certificate: %s, want P-384", got)
	}
	// A P-256 certificate from before is replaced, with a new pin.
	if err := newCert(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), elliptic.P256()); err != nil {
		t.Fatal(err)
	}
	old, _ := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	oldPin, _ := spkiPin(old)
	c2, _, err := LoadCredentials(dir)
	if err != nil {
		t.Fatal(err)
	}
	if curve(c2.Cert) != "P-384" || c2.Pin == oldPin || c2.Token != c.Token {
		t.Errorf("after a P-256 certificate: curve %s, pin changed %v, token kept %v", curve(c2.Cert), c2.Pin != oldPin, c2.Token == c.Token)
	}
}

func TestCredentials(t *testing.T) {
	dir := t.TempDir()
	c1, created, err := LoadCredentials(dir)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	c2, created, err := LoadCredentials(dir)
	if err != nil || created || c2.Token != c1.Token || c2.Pin != c1.Pin {
		t.Fatalf("second load: created=%v err=%v; token/pin changed", created, err)
	}
	if len(c1.Token) != 64 || !strings.HasPrefix(c1.Pin, "sha256/") || len(c1.Pin) != 7+44 {
		t.Errorf("token %q pin %q", c1.Token, c1.Pin)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "token")); fi.Mode().Perm() != 0o600 {
		t.Errorf("token mode %v", fi.Mode())
	}

	uri := c1.PairingURI("https://192.168.1.1:8443")
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "fltr" || u.Host != "pair" {
		t.Fatalf("PairingURI = %q", uri)
	}
	if q := u.Query(); q.Get("url") != "https://192.168.1.1:8443" || q.Get("token") != c1.Token || q.Get("pin") != c1.Pin {
		t.Errorf("PairingURI query = %v", q)
	}
	text, err := QRText(uri)
	if err != nil || strings.Count(text, "\n") < 20 {
		t.Errorf("QRText: %v\n%s", err, text)
	}
	if png, err := QRPNG(uri); err != nil || string(png[1:4]) != "PNG" {
		t.Errorf("QRPNG: %v", err)
	}
}

func TestListenTLSPin(t *testing.T) {
	f := newFixture(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	if err := f.srv.Listen([]string{addr}); err != nil {
		t.Fatal(err)
	}
	defer f.srv.Close()

	// What the app does: trust the certificate only if its key matches the pin.
	var pin string
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			pin = "sha256/" + base64.StdEncoding.EncodeToString(sum[:])
			return nil
		},
	}}}
	req, _ := http.NewRequest("GET", "https://"+addr+"/api/v1/status", nil)
	req.Header.Set("Authorization", "Bearer "+f.token)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || pin != f.srv.cfg.Credentials.Pin {
		t.Errorf("status %d, pin %q, want %q", resp.StatusCode, pin, f.srv.cfg.Credentials.Pin)
	}
}

// pair sends a /pair request without a token from remote.
func (f *fixture) pair(srv *Server, method, remote string, out any) int {
	f.t.Helper()
	r := httptest.NewRequest(method, "/api/v1/pair", nil)
	r.RemoteAddr = remote
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, r)
	if out != nil && w.Code < 300 {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			f.t.Fatalf("%s /pair: %v in %q", method, err, w.Body)
		}
	}
	return w.Code
}

type pairInfo struct {
	FLTR    bool   `json:"fltr"`
	Name    string `json:"name"`
	Open    bool   `json:"open"`
	Expired bool   `json:"expired"`
}

// windowServer is a server like f's, with a 72h pairing window and its own clock.
func (f *fixture) windowServer(now *time.Time) *Server {
	return New(Config{
		Credentials: f.srv.cfg.Credentials,
		Home:        testHome().Contains,
		AutoPair:    true,
		PairWindow:  72 * time.Hour,
		Now:         func() time.Time { return *now },
	})
}

func TestAutoPairWindow(t *testing.T) {
	f := newFixture(t)
	const home = "192.168.1.70:1234"
	now := f.now
	srv := f.windowServer(&now)
	var info pairInfo
	if f.pair(srv, "GET", home, &info); !info.Open || info.Expired {
		t.Fatalf("GET /pair at setup = %+v, want open", info)
	}
	if got := f.srv.cfg.Credentials.pairWindowStart(); !got.Equal(f.now) {
		t.Fatalf("window start on disk = %v, want %v", got, f.now)
	}

	now = f.now.Add(71 * time.Hour)
	if f.pair(srv, "GET", home, &info); !info.Open {
		t.Fatal("GET /pair after 71h: closed, want open")
	}

	// A restart keeps the window's start, so it still closes on time.
	now = f.now.Add(72 * time.Hour)
	srv = f.windowServer(&now)
	if f.pair(srv, "GET", home, &info); info.Open || !info.Expired {
		t.Fatalf("GET /pair after 72h = %+v, want closed and expired", info)
	}
	r := httptest.NewRequest("POST", "/api/v1/pair", nil)
	r.RemoteAddr = home
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "factory-reset") {
		t.Fatalf("POST /pair after 72h = %d %s, want 409 about a factory reset", w.Code, w.Body)
	}

	// The QR code still works, and once an app has paired, it's "paired", not "expired".
	if code := f.doAs(f.setup, "POST", "/api/v1/phones", "", nil); code != http.StatusCreated {
		t.Fatalf("pairing with the token after the window: %d", code)
	}
	srv = f.windowServer(&now)
	if f.pair(srv, "GET", home, &info); info.Open || info.Expired {
		t.Fatalf("GET /pair after pairing = %+v, want closed, not expired", info)
	}
}

func TestAutoPairWindowWaitsForTheClock(t *testing.T) {
	f := newFixture(t)
	const home = "192.168.1.70:1234"
	now := time.Date(1970, 1, 1, 0, 5, 0, 0, time.UTC) // no battery-backed clock, no time server yet
	srv := f.windowServer(&now)
	var info pairInfo
	if f.pair(srv, "GET", home, &info); !info.Open {
		t.Fatal("GET /pair before the clock is set: closed, want open")
	}
	if got := f.srv.cfg.Credentials.pairWindowStart(); !got.IsZero() {
		t.Fatalf("window started at %v before the clock was set", got)
	}
	now = f.now
	if f.pair(srv, "GET", home, &info); !info.Open {
		t.Fatal("GET /pair once the clock is set: closed, want open")
	}
	now = f.now.Add(72 * time.Hour)
	if f.pair(srv, "GET", home, &info); info.Open || !info.Expired {
		t.Fatalf("GET /pair 72h after the clock was set = %+v, want expired", info)
	}
}

func TestAutoPairNoWindow(t *testing.T) {
	f := newFixture(t) // PairWindow 0: no limit
	f.now = f.now.Add(365 * 24 * time.Hour)
	var info pairInfo
	if f.pair(f.srv, "GET", "192.168.1.70:1234", &info); !info.Open || info.Expired {
		t.Fatalf("GET /pair a year on with no window = %+v, want open", info)
	}
}

func TestAutoPair(t *testing.T) {
	f := newFixture(t)
	const home = "192.168.1.70:1234"
	var info pairInfo
	if code := f.pair(f.srv, "GET", home, &info); code != http.StatusOK || !info.FLTR || !info.Open || info.Name != "fltr-test" {
		t.Fatalf("GET /pair = %d %+v, want open", code, info)
	}
	if code := f.pair(f.srv, "POST", "203.0.113.5:1234", nil); code != http.StatusForbidden {
		t.Fatalf("POST /pair from outside: %d, want 403", code)
	}
	var got struct{ Token string }
	if code := f.pair(f.srv, "POST", home, &got); code != http.StatusOK || got.Token != f.setup {
		t.Fatalf("POST /pair = %d, token %q, want the token", code, got.Token)
	}
	if code := f.pair(f.srv, "POST", "192.168.1.71:1234", &got); code != http.StatusConflict {
		t.Fatalf("second POST /pair: %d, want 409", code)
	}
	if f.pair(f.srv, "GET", home, &info); info.Open {
		t.Fatal("GET /pair after pairing: still open")
	}

	// Closed for good, across restarts, until the token is replaced.
	creds, created, err := LoadCredentials(filepath.Join(f.dir, "api"))
	if err != nil || created {
		t.Fatalf("LoadCredentials = %v, %v", created, err)
	}
	if creds.PairOpen() {
		t.Fatal("PairOpen after pairing and reloading")
	}
	os.Remove(filepath.Join(f.dir, "api", "token"))
	if creds, _, err = LoadCredentials(filepath.Join(f.dir, "api")); err != nil || !creds.PairOpen() {
		t.Fatalf("new token: PairOpen = false (%v), want true", err)
	}
}

func TestAutoPairClosedByQRCode(t *testing.T) {
	f := newFixture(t)
	if code := f.doAs(f.setup, "POST", "/api/v1/phones", "", nil); code != http.StatusCreated {
		t.Fatalf("pairing: %d", code)
	}
	if code := f.pair(f.srv, "POST", "192.168.1.70:1234", nil); code != http.StatusConflict {
		t.Fatalf("POST /pair after an app used the token: %d, want 409", code)
	}
	if f.srv.cfg.Credentials.PairOpen() {
		t.Fatal("pairing still marked open on disk")
	}
}

func TestAutoPairOff(t *testing.T) {
	f := newFixture(t)
	srv := New(Config{Credentials: f.srv.cfg.Credentials, Home: testHome().Contains})
	var info pairInfo
	if f.pair(srv, "GET", "192.168.1.70:1234", &info); info.Open {
		t.Fatal("GET /pair with AutoPair off: open")
	}
	if code := f.pair(srv, "POST", "192.168.1.70:1234", nil); code != http.StatusConflict {
		t.Fatalf("POST /pair with AutoPair off: %d, want 409", code)
	}
}

func TestAutoPairExistingToken(t *testing.T) {
	// A token from before auto-pairing existed has no marker: closed.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte(strings.Repeat("ab", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	creds, created, err := LoadCredentials(dir)
	if err != nil || created {
		t.Fatalf("LoadCredentials = %v, %v", created, err)
	}
	if creds.PairOpen() {
		t.Fatal("PairOpen for an existing token")
	}
}

func TestNames(t *testing.T) {
	f := newFixture(t)
	mac, _ := net.ParseMAC("02:00:00:00:00:01")
	f.srv.Seen(netip.MustParseAddr("192.168.1.10"), mac, "Chrome", "", "", f.now)
	f.srv.Seen(netip.MustParseAddr("192.168.1.11"), nil, "", "", "", f.now.Add(time.Second))

	var n DeviceName
	if code := f.do("PUT", "/api/v1/names", `{"type":"mac","value":"02:00:00:00:00:01","name":"  Alice's iPad "}`, &n); code != http.StatusOK ||
		n != (DeviceName{"mac", "02:00:00:00:00:01", "Alice's iPad"}) {
		t.Fatalf("PUT mac name = %d %+v", code, n)
	}
	// A name by IP; a later name by MAC for the same device wins over it.
	if code := f.do("PUT", "/api/v1/names", `{"type":"ip","value":"192.168.1.11","name":"Printer"}`, &n); code != http.StatusOK || n.Value != "192.168.1.11/32" {
		t.Fatalf("PUT ip name = %d %+v", code, n)
	}
	if code := f.do("PUT", "/api/v1/names", `{"type":"ip","value":"192.168.1.10","name":"Old name"}`, nil); code != http.StatusOK {
		t.Fatalf("PUT ip name for the iPad: %d", code)
	}

	var ds []Device
	f.do("GET", "/api/v1/devices", "", &ds)
	if len(ds) != 2 || ds[0].Name != "Printer" || ds[1].Name != "Alice's iPad" {
		t.Fatalf("devices = %+v", ds)
	}
	var alice User
	f.do("GET", "/api/v1/users/alice", "", &alice)
	if len(alice.Devices) != 1 || alice.Devices[0].Name != "Alice's iPad" {
		t.Fatalf("alice's devices = %+v", alice.Devices)
	}
	var ns []DeviceName
	f.do("GET", "/api/v1/names", "", &ns)
	if len(ns) != 3 || ns[0].Value != "192.168.1.10/32" || ns[2].Type != "mac" {
		t.Fatalf("names = %+v", ns)
	}

	// An empty name removes it, and the settings file keeps names across loads.
	if code := f.do("PUT", "/api/v1/names", `{"type":"ip","value":"192.168.1.11","name":""}`, nil); code != http.StatusOK {
		t.Fatalf("clearing a name: %d", code)
	}
	set, err := settings.Load(filepath.Join(f.dir, "api", "settings.json"))
	if err != nil || len(set.Names) != 2 || set.Names["mac 02:00:00:00:00:01"] != "Alice's iPad" {
		t.Fatalf("settings names = %v, %v", set.Names, err)
	}

	for _, body := range []string{
		`{"type":"ja4","value":"x","name":"n"}`,
		`{"type":"mac","value":"nope","name":"n"}`,
		`{"type":"ip","value":"192.168.1.12","name":"` + strings.Repeat("x", maxNameLen+1) + `"}`,
		`{"type":"ip","value":"192.168.1.12","name":"a\u0007b"}`,
	} {
		if code := f.do("PUT", "/api/v1/names", body, nil); code != http.StatusBadRequest {
			t.Errorf("PUT %s: %d, want 400", body, code)
		}
	}
}

func TestDevicesKeptForThirtyDays(t *testing.T) {
	f := newFixture(t)
	phone, _ := net.ParseMAC("5c:33:7b:e1:50:a6")
	laptop, _ := net.ParseMAC("fc:34:97:e2:68:1f")
	f.srv.Seen(netip.MustParseAddr("192.168.1.30"), phone, "", "", "", f.now.Add(-2*time.Hour))
	f.srv.Seen(netip.MustParseAddr("192.168.1.31"), laptop, "", "", "", f.now.Add(-time.Minute))
	f.srv.SaveSeen()

	// After a restart: both listed, only the laptop active.
	srv2 := New(f.srv.cfg)
	var ds []Device
	r := httptest.NewRequest("GET", "/api/v1/devices", nil)
	r.RemoteAddr = "192.168.1.50:40000"
	r.Header.Set("Authorization", "Bearer "+f.token)
	w := httptest.NewRecorder()
	srv2.Handler().ServeHTTP(w, r)
	if err := json.Unmarshal(w.Body.Bytes(), &ds); err != nil {
		t.Fatal(err)
	}
	if len(ds) != 2 || ds[0].MAC != laptop.String() || !ds[0].Active || ds[1].Active {
		t.Fatalf("after a restart = %+v", ds)
	}

	// 31 days later the phone is gone; seen again, it's back and active.
	f.now = f.now.Add(31 * 24 * time.Hour)
	f.srv.Seen(netip.MustParseAddr("192.168.1.31"), laptop, "", "", "", f.now)
	ds = nil
	f.do("GET", "/api/v1/devices", "", &ds)
	if len(ds) != 1 || ds[0].MAC != laptop.String() || !ds[0].Active {
		t.Errorf("a month later = %+v", ds)
	}
}

// Failed attempts are counted per phone away from home, whose requests have
// no IP address, so one phone's failures can't lock the others out.
func TestFailKey(t *testing.T) {
	remote := func(id peer.ID) *http.Request {
		r := httptest.NewRequest("GET", "/api/v1/status", nil)
		r.RemoteAddr = id.String()
		return r.WithContext(context.WithValue(r.Context(), remoteKey{}, id))
	}
	a, b := failKey(remote(peer.ID("phone-a"))), failKey(remote(peer.ID("phone-b")))
	if a == b {
		t.Errorf("two phones share the key %q", a)
	}
	home := httptest.NewRequest("GET", "/api/v1/status", nil)
	home.RemoteAddr = "192.168.1.66:1234"
	if k := failKey(home); k != "ip 192.168.1.66" {
		t.Errorf("home key = %q", k)
	}
}

func TestOneLine(t *testing.T) {
	for in, want := range map[string]string{
		"Mia's phone":                        "Mia's phone",
		"x\n2026/12/22 12:00:00 reset: FLTR": `x\n2026/12/22 12:00:00 reset: FLTR`,
		"tab\there\r":                        `tab\there\r`,
		"émoji ✓":                            "émoji ✓",
	} {
		if got := oneLine(in); got != want {
			t.Errorf("oneLine(%q) = %q, want %q", in, got, want)
		}
	}
}

// If saving when the pairing window started fails, the window still closes
// on time in this run, rather than staying open while saving keeps failing.
func TestAutoPairWindowSaveFails(t *testing.T) {
	f := newFixture(t)
	const home = "192.168.1.70:1234"
	dir := f.srv.cfg.Credentials.Dir
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	if os.WriteFile(filepath.Join(dir, "probe"), nil, 0o600) == nil {
		t.Skip("can't make the directory unwritable (running as root?)")
	}
	now := f.now
	srv := f.windowServer(&now)
	var info pairInfo
	if f.pair(srv, "GET", home, &info); !info.Open {
		t.Fatalf("GET /pair at setup = %+v, want open", info)
	}
	now = f.now.Add(72 * time.Hour)
	if f.pair(srv, "GET", home, &info); info.Open || !info.Expired {
		t.Fatalf("GET /pair after 72h with the start unsaved = %+v, want closed and expired", info)
	}
}
