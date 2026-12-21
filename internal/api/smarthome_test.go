package api

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/devinfo"
	"github.com/ascension-association/FLTR-appliance/internal/filter"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

const (
	doorbellMAC = "68:54:5a:54:01:23"
	doorbellIP  = "192.168.1.30"
)

// smartFixture has a doorbell seen on the network, with allow and lock files.
func smartFixture(t *testing.T) (*fixture, string, string) {
	f := newFixture(t)
	allows, locks := filepath.Join(f.dir, "allows.json"), filepath.Join(f.dir, "locks.json")
	f.srv.cfg.AllowFile, f.srv.requests.allowPath, f.srv.cfg.LockFile = allows, allows, locks
	hw, _ := net.ParseMAC(doorbellMAC)
	f.srv.cfg.LookupMAC = func(ip netip.Addr) net.HardwareAddr {
		if ip.String() == doorbellIP || ip.String() == "fd00::30" {
			return hw
		}
		return nil
	}
	f.srv.Seen(netip.MustParseAddr(doorbellIP), hw, "", "", "", f.now)
	return f, allows, locks
}

func TestSmartHomeMark(t *testing.T) {
	f, _, _ := smartFixture(t)
	gw, _ := net.ParseMAC("aa:bb:cc:00:00:01")
	f.srv.cfg.Gateway = func() (netip.Addr, net.HardwareAddr) { return netip.MustParseAddr("192.168.1.1"), gw }

	// The doorbell was given to a kid by mistake, with their tablet.
	body := `{"allowance_seconds":3600,"devices":[{"type":"mac","value":"` + doorbellMAC + `"},{"type":"mac","value":"aa:bb:cc:00:00:77"}]}`
	if code := f.do("PUT", "/api/v1/users/kid", body, nil); code != http.StatusOK {
		t.Fatalf("PUT user = %d", code)
	}
	var got struct {
		MAC       string `json:"mac"`
		SmartHome bool   `json:"smart_home"`
	}
	if code := f.do("PUT", "/api/v1/smart-home/68-54-5A-54-01-23", "", &got); code != http.StatusOK || got.MAC != doorbellMAC || !got.SmartHome {
		t.Fatalf("PUT = %d %+v", code, got)
	}
	set, _ := settings.Load(f.srv.cfg.SettingsPath)
	if !slices.Equal(set.SmartHome, []string{doorbellMAC}) {
		t.Errorf("settings smart_home = %v", set.SmartHome)
	}
	if slices.Contains(set.Users["kid"].Devices, settings.Device{Type: "mac", Value: doorbellMAC}) {
		t.Error("still the kid's device")
	}
	if n := len(f.audits); n == 0 || f.audits[n-1].Change != "smart_home" || !strings.Contains(f.audits[n-1].Detail, "taking it off kid") {
		t.Errorf("audit = %+v", f.audits)
	}
	if !f.srv.SmartHome("68:54:5A:54:01:23") || f.srv.SmartHome("aa:bb:cc:00:00:77") || f.srv.SmartHome("") {
		t.Error("SmartHome is wrong")
	}

	var ds []Device
	f.do("GET", "/api/v1/devices", "", &ds)
	i := slices.IndexFunc(ds, func(d Device) bool { return d.MAC == doorbellMAC })
	if i < 0 || !ds[i].SmartHome || ds[i].Locked || ds[i].LockFrom == nil || !ds[i].LockFrom.Equal(f.now.Add(learnFor)) || ds[i].User != "" {
		t.Errorf("listed as %+v", ds[i])
	}

	// Given to someone again, it's no longer smart home gear.
	if code := f.do("PUT", "/api/v1/users/kid", body, nil); code != http.StatusOK {
		t.Fatalf("PUT user = %d", code)
	}
	set, _ = settings.Load(f.srv.cfg.SettingsPath)
	if len(set.SmartHome) != 0 {
		t.Errorf("smart_home = %v after giving it to the kid", set.SmartHome)
	}

	// Not someone's only device when they have no allowance of their own.
	if code := f.do("PUT", "/api/v1/users/sam", `{"devices":[{"type":"mac","value":"aa:bb:cc:00:00:88"}]}`, nil); code != http.StatusOK {
		t.Fatalf("PUT sam = %d", code)
	}
	if code := f.do("PUT", "/api/v1/smart-home/aa:bb:cc:00:00:88", "", nil); code != http.StatusBadRequest {
		t.Errorf("PUT sam's only device = %d, want 400", code)
	}
	// Never the router.
	if code := f.do("PUT", "/api/v1/smart-home/aa:bb:cc:00:00:01", "", nil); code != http.StatusBadRequest {
		t.Errorf("PUT router = %d, want 400", code)
	}

	f.do("PUT", "/api/v1/smart-home/"+doorbellMAC, "", nil)
	if code := f.do("DELETE", "/api/v1/smart-home/"+doorbellMAC, "", &got); code != http.StatusOK || got.SmartHome {
		t.Fatalf("DELETE = %d %+v", code, got)
	}
	if f.srv.SmartHome(doorbellMAC) {
		t.Error("still smart home after DELETE")
	}
	if _, ok := f.srv.smart.get(doorbellMAC); ok {
		t.Error("what it learned is kept after DELETE")
	}
}

func readLocks(t *testing.T, path string) []filter.DeviceLock {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var locks []filter.DeviceLock
	if err := json.Unmarshal(b, &locks); err != nil {
		t.Fatal(err)
	}
	return locks
}

func TestSmartHomeLearnThenLock(t *testing.T) {
	f, allows, locks := smartFixture(t)
	ip := netip.MustParseAddr(doorbellIP)

	// Not marked yet: nothing learned.
	f.srv.LearnLookups(ip, []string{"fw.ring.com"}, f.now)
	if _, ok := f.srv.smart.get(doorbellMAC); ok {
		t.Error("learned about a device that isn't smart home gear")
	}

	f.do("PUT", "/api/v1/smart-home/"+doorbellMAC, "", nil)
	f.srv.LearnLookups(ip, []string{"fw.ring.com", "es.ring.com", "abc.execute-api.us-east-1.amazonaws.com", "30.1.168.192.in-addr.arpa"}, f.now)
	f.srv.LearnLookups(netip.MustParseAddr("fd00::30"), []string{"Pool.NTP.org."}, f.now) // over IPv6, by MAC address
	st, _ := f.srv.smart.get(doorbellMAC)
	if want := []string{"amazonaws.com", "ntp.org", "ring.com"}; !slices.Equal(st.Learned, want) {
		t.Errorf("learned %v, want %v", st.Learned, want)
	}

	// Learning: not locked.
	f.srv.SyncAllows()
	if l := readLocks(t, locks); len(l) != 0 {
		t.Errorf("locked while learning: %+v", l)
	}

	// A site allowed for the doorbell alone.
	var allowed struct {
		Domains []string `json:"domains"`
	}
	if code := f.do("PUT", "/api/v1/devices/"+doorbellMAC+"/allow/https:%2F%2FNest.com%2Fx", "", &allowed); code != http.StatusOK || !slices.Equal(allowed.Domains, []string{"nest.com"}) {
		t.Fatalf("PUT allow = %d %+v", code, allowed)
	}
	if code := f.do("PUT", "/api/v1/devices/"+doorbellIP+"/allow/nest.com", "", nil); code != http.StatusBadRequest {
		t.Errorf("allow by IP address = %d, want 400", code)
	}
	b, _ := os.ReadFile(allows)
	var al []filter.DeviceAllow
	json.Unmarshal(b, &al)
	if len(al) != 1 || al[0].Domain != "nest.com" || al[0].All || !slices.Contains(al[0].Clients, ip) {
		t.Errorf("allows = %+v", al)
	}

	// A week on, it's locked to what it learned, what's allowed and time servers.
	f.now = f.now.Add(learnFor + time.Minute)
	f.srv.LearnLookups(ip, []string{"www.tiktok.com"}, f.now) // too late to learn
	f.srv.SyncAllows()
	l := readLocks(t, locks)
	if len(l) != 1 || l[0].MAC != doorbellMAC || !slices.Contains(l[0].Clients, ip) {
		t.Fatalf("locks = %+v", l)
	}
	for _, d := range []string{"ring.com", "amazonaws.com", "nest.com", "time.apple.com"} {
		if !slices.Contains(l[0].Domains, d) {
			t.Errorf("lock lacks %s: %v", d, l[0].Domains)
		}
	}
	if slices.Contains(l[0].Domains, "tiktok.com") {
		t.Error("learned after the week")
	}
	var ds []Device
	f.do("GET", "/api/v1/devices", "", &ds)
	if i := slices.IndexFunc(ds, func(d Device) bool { return d.MAC == doorbellMAC }); i < 0 || !ds[i].Locked || !slices.Equal(ds[i].AllowedSites, []string{"nest.com"}) {
		t.Errorf("listed as %+v", ds)
	}

	if code := f.do("DELETE", "/api/v1/devices/"+doorbellMAC+"/allow/nest.com", "", &allowed); code != http.StatusOK || len(allowed.Domains) != 0 {
		t.Fatalf("DELETE allow = %d %+v", code, allowed)
	}
	if n := len(f.audits); n == 0 || !strings.Contains(f.audits[n-1].Detail, "stopped allowing nest.com") {
		t.Errorf("audit = %+v", f.audits)
	}
	if l := readLocks(t, locks); slices.Contains(l[0].Domains, "nest.com") {
		t.Error("still in the lock after DELETE")
	}

	// One that learned nothing all week keeps learning instead.
	f.srv.smart.devs[doorbellMAC].Learned = nil
	f.srv.SyncAllows()
	if l := readLocks(t, locks); len(l) != 0 {
		t.Errorf("locked a device that learned nothing: %+v", l)
	}
}

func TestSmartHomeHeldWhileLearning(t *testing.T) {
	f, _, locks := smartFixture(t)
	ip := netip.MustParseAddr(doorbellIP)
	kept := map[string]time.Time{}
	f.srv.cfg.Threat.Kept = func() map[string]time.Time { return kept }
	f.do("PUT", "/api/v1/smart-home/"+doorbellMAC, "", nil)
	f.srv.LearnLookups(ip, []string{"fw.ring.com"}, f.now)

	// Held in its learning week: locked at once to what it learned so far,
	// and it learns nothing more.
	kept[doorbellMAC] = f.now
	f.srv.LearnLookups(ip, []string{"evil.example.net"}, f.now.Add(time.Hour))
	f.srv.SyncAllows()
	l := readLocks(t, locks)
	if len(l) != 1 || l[0].MAC != doorbellMAC || !slices.Contains(l[0].Domains, "ring.com") || slices.Contains(l[0].Domains, "example.net") {
		t.Fatalf("locks while held = %+v", l)
	}
	var ds []Device
	f.do("GET", "/api/v1/devices", "", &ds)
	if i := slices.IndexFunc(ds, func(d Device) bool { return d.MAC == doorbellMAC }); i < 0 || !ds[i].Locked {
		t.Errorf("listed as %+v", ds)
	}

	// Let go: learning again, and unlocked until its week is up.
	delete(kept, doorbellMAC)
	f.srv.SyncAllows()
	if l := readLocks(t, locks); len(l) != 0 {
		t.Errorf("locked after it was let go: %+v", l)
	}
	f.srv.LearnLookups(ip, []string{"es.nest.com"}, f.now.Add(2*time.Hour))
	if st, _ := f.srv.smart.get(doorbellMAC); !slices.Equal(st.Learned, []string{"nest.com", "ring.com"}) {
		t.Errorf("learned %v", st.Learned)
	}

	// Held having learned nothing: kept to its looked-up addresses only.
	f.srv.smart.devs[doorbellMAC].Learned = nil
	kept[doorbellMAC] = f.now
	f.srv.SyncAllows()
	if l := readLocks(t, locks); len(l) != 0 {
		t.Errorf("locked a held device that learned nothing: %+v", l)
	}
}

func TestSmartHomeImpostors(t *testing.T) {
	f, _, _ := smartFixture(t)
	info := devinfo.Info{OS: "Linux", Hostname: "RingDoorbell-23", DHCPParams: "1,3,6,12,15,28,42"}
	f.srv.cfg.DeviceInfo = func(net.HardwareAddr, netip.Addr) devinfo.Info { return info }
	f.do("PUT", "/api/v1/smart-home/"+doorbellMAC, "", nil)
	f.do("PUT", "/api/v1/names", `{"type":"mac","value":"`+doorbellMAC+`","name":"Doorbell"}`, nil)

	if imps := f.srv.SmartHomeImpostors(); len(imps) != 0 {
		t.Errorf("first heard: %+v", imps)
	}
	// In its learning week, another way it asks for its network settings
	// (from standby, say) is learned, not reported.
	info = devinfo.Info{OS: "Linux", Hostname: "RingDoorbell-23", DHCPParams: "1,3,6,15"}
	if imps := f.srv.SmartHomeImpostors(); len(imps) != 0 {
		t.Errorf("learning week: %+v", imps)
	}
	f.now = f.now.Add(learnFor)
	if imps := f.srv.SmartHomeImpostors(); len(imps) != 0 {
		t.Errorf("heard as it was in its learning week: %+v", imps)
	}
	// A phone with the doorbell's MAC address.
	info = devinfo.Info{OS: "Android", Hostname: "Pixel-8", DHCPParams: "1,3,6,15,26,28,51,58,59,43,114"}
	imps := f.srv.SmartHomeImpostors()
	if len(imps) != 1 || imps[0].MAC != doorbellMAC || imps[0].Name != "Doorbell" || !strings.Contains(imps[0].How, "Android") {
		t.Fatalf("impostors = %+v", imps)
	}
	var ds []Device
	f.do("GET", "/api/v1/devices", "", &ds)
	if i := slices.IndexFunc(ds, func(d Device) bool { return d.MAC == doorbellMAC }); i < 0 || !ds[i].Impostor {
		t.Errorf("not flagged: %+v", ds)
	}
	// Only a different DHCP fingerprint.
	info = devinfo.Info{OS: "Linux", Hostname: "RingDoorbell-23", DHCPParams: "1,3,6"}
	if imps := f.srv.SmartHomeImpostors(); len(imps) != 1 || !strings.Contains(imps[0].How, "network settings") {
		t.Errorf("impostors = %+v", imps)
	}
	// The doorbell heard as itself again.
	info = devinfo.Info{OS: "Linux", Hostname: "RingDoorbell-23", DHCPParams: "1,3,6,12,15,28,42"}
	if imps := f.srv.SmartHomeImpostors(); len(imps) != 0 {
		t.Errorf("impostors = %+v", imps)
	}
	if st, _ := f.srv.smart.get(doorbellMAC); st.Impostor != nil {
		t.Error("still flagged")
	}
	// After a reset it says other things: a parent says it's really it.
	info = devinfo.Info{OS: "Linux", Hostname: "RingDoorbell-99"}
	if imps := f.srv.SmartHomeImpostors(); len(imps) != 1 {
		t.Errorf("impostors = %+v", imps)
	}
	f.do("PUT", "/api/v1/smart-home/"+doorbellMAC, "", nil)
	if imps := f.srv.SmartHomeImpostors(); len(imps) != 0 {
		t.Errorf("after the parent said it's the device: %+v", imps)
	}
	if st, _ := f.srv.smart.get(doorbellMAC); st.Pin == nil || st.Pin.Hostname != "RingDoorbell-23" ||
		!slices.ContainsFunc(st.Known, func(p smartPin) bool { return p.Hostname == "RingDoorbell-99" }) {
		t.Errorf("not learned: %+v %+v", st.Pin, st.Known)
	}
	// Heard either way, it's itself; the phone still isn't.
	for _, in := range []devinfo.Info{{OS: "Linux", Hostname: "RingDoorbell-99"}, {OS: "Linux", Hostname: "RingDoorbell-23", DHCPParams: "1,3,6,12,15,28,42"}} {
		info = in
		if imps := f.srv.SmartHomeImpostors(); len(imps) != 0 {
			t.Errorf("%+v: impostors = %+v", in, imps)
		}
	}
	info = devinfo.Info{OS: "Android", Hostname: "Pixel-8"}
	if imps := f.srv.SmartHomeImpostors(); len(imps) != 1 {
		t.Errorf("phone after trust: %+v", imps)
	}
}

func TestSmartHomeForget(t *testing.T) {
	f, _, _ := smartFixture(t)
	f.do("PUT", "/api/v1/smart-home/"+doorbellMAC, "", nil)
	f.do("PUT", "/api/v1/devices/"+doorbellMAC+"/allow/nest.com", "", nil)
	if code := f.do("DELETE", "/api/v1/devices/"+doorbellMAC, "", nil); code != http.StatusNoContent {
		t.Fatalf("DELETE device = %d", code)
	}
	set, _ := settings.Load(f.srv.cfg.SettingsPath)
	if len(set.SmartHome) != 0 || len(set.DeviceAllow) != 0 {
		t.Errorf("settings kept %v %v", set.SmartHome, set.DeviceAllow)
	}
	if _, ok := f.srv.smart.get(doorbellMAC); ok {
		t.Error("what it learned is kept")
	}
}

func TestRegistrable(t *testing.T) {
	for in, want := range map[string]string{
		"fw.ring.com": "ring.com",
		"Ring.com.":   "ring.com",
		"abc.execute-api.us-east-1.amazonaws.com": "amazonaws.com",
		"a.b.example.co.uk":                       "example.co.uk",
		"mybucket.s3.amazonaws.com":               "amazonaws.com",
		"foo.github.io":                           "github.io",
		"com":                                     "com",
		"localhost":                               "localhost",
	} {
		if got := registrable(in); got != want {
			t.Errorf("registrable(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSharedDevice(t *testing.T) {
	f, _, _ := smartFixture(t)
	info := devinfo.Info{OS: "Linux", Hostname: "BRAVIA-4K"}
	f.srv.cfg.DeviceInfo = func(net.HardwareAddr, netip.Addr) devinfo.Info { return info }
	body := `{"allowance_seconds":86400,"shared":true,"devices":[{"type":"mac","value":"` + doorbellMAC + `"}]}`
	var u User
	if code := f.do("PUT", "/api/v1/users/Living_room_TV", body, &u); code != http.StatusOK || !u.Shared {
		t.Fatalf("PUT = %d %+v", code, u)
	}
	// Shared stays when the app PUTs the user again without it.
	if code := f.do("PUT", "/api/v1/users/Living_room_TV", `{"allowance_seconds":7200,"devices":[{"type":"mac","value":"`+doorbellMAC+`"}]}`, &u); code != http.StatusOK || !u.Shared {
		t.Errorf("PUT again = %d %+v", code, u)
	}
	if code := f.do("PUT", "/api/v1/users/Living_room_TV/pin", `{"pin":"1234"}`, nil); code != http.StatusBadRequest {
		t.Errorf("PUT pin = %d, want 400", code)
	}

	// Watched for impostors, like smart home gear, after a learning week.
	if imps := f.srv.SmartHomeImpostors(); len(imps) != 0 {
		t.Errorf("first heard: %+v", imps)
	}
	f.now = f.now.Add(learnFor)
	info = devinfo.Info{OS: "Android", Hostname: "Pixel-8"}
	imps := f.srv.SmartHomeImpostors()
	if len(imps) != 1 || imps[0].Shared != "Living_room_TV" {
		t.Fatalf("impostors = %+v", imps)
	}
	var ds []Device
	f.do("GET", "/api/v1/devices", "", &ds)
	if i := slices.IndexFunc(ds, func(d Device) bool { return d.MAC == doorbellMAC }); i < 0 || !ds[i].Impostor || ds[i].SmartHome {
		t.Errorf("listed as %+v", ds)
	}
	// The parent says it's really the TV (a new Android TV box, say).
	if code := f.do("PUT", "/api/v1/devices/"+doorbellMAC+"/trust", "", nil); code != http.StatusNoContent {
		t.Fatalf("PUT trust = %d", code)
	}
	if imps := f.srv.SmartHomeImpostors(); len(imps) != 0 {
		t.Errorf("after trust: %+v", imps)
	}
	if n := len(f.audits); n == 0 || f.audits[n-1].Change != "device_trusted" {
		t.Errorf("audit = %+v", f.audits)
	}
}
