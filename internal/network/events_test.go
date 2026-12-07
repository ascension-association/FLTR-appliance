package network

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/settings"
	"github.com/ascension-association/FLTR-appliance/internal/steer"
)

func TestNetEventLine(t *testing.T) {
	for _, want := range []NetEvent{
		{Kind: EventSteerConflict, MAC: "02:00:00:00:00:99"},
		{Kind: EventLargeNetwork, Subnet: "10.0.0.0/16", Hosts: 65534},
		{Kind: EventLargeNetwork, Hosts: 1024, Full: true},
		{Kind: EventBlocklist, Domains: map[string]int{"Ads": 300000, "Adult content": 900000}},
	} {
		var b bytes.Buffer
		writeNetEvent(&b, want)
		got, ok := parseNetEvent(strings.TrimSuffix(b.String(), "\n"))
		if !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("round trip of %q = %+v, %v", b.String(), got, ok)
		}
		if _, ok := parseBlockEvent(strings.TrimSuffix(b.String(), "\n")); ok {
			t.Errorf("%q taken for a block", b.String())
		}
	}
	for _, l := range []string{"hello", "@event ", "@event {not json", `@event {}`, `steer: @event {"kind":"x"}`} {
		if _, ok := parseNetEvent(l); ok {
			t.Errorf("parseNetEvent(%q) took it", l)
		}
	}
}

func TestExcludeWatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	flags, _ := steer.ParseExclusions("192.168.1.3")
	w := &excludeWatch{path: path, flags: flags}
	ext, nas := netip.MustParseAddr("192.168.1.3"), netip.MustParseAddr("192.168.1.4")

	// No settings yet: -exclude's devices.
	e, ok := w.load()
	if !ok || !e.Has(ext, nil) || e.Has(nas, nil) {
		t.Fatalf("first load = %v, %v", e, ok)
	}
	if _, ok := w.load(); ok {
		t.Error("unchanged settings reported as a change")
	}

	write := func(set *settings.Settings, at time.Time) {
		t.Helper()
		if err := set.Save(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now()
	write(&settings.Settings{Users: map[string]settings.User{}, SteerExclude: []string{"192.168.1.4"}}, at)
	e, ok = w.load()
	if !ok || !e.Has(ext, nil) || !e.Has(nas, nil) {
		t.Fatalf("after the app's change: %v, %v", e, ok)
	}
	// Another setting changed: the file did, the list didn't.
	write(&settings.Settings{Users: map[string]settings.User{}, SteerExclude: []string{"192.168.1.4"}, BlockIPv6: true}, at.Add(time.Second))
	if _, ok := w.load(); ok {
		t.Error("an unrelated settings change reported")
	}
	write(&settings.Settings{Users: map[string]settings.User{}}, at.Add(2*time.Second))
	e, ok = w.load()
	if !ok || !e.Has(ext, nil) || e.Has(nas, nil) {
		t.Errorf("after the app's list emptied: %v, %v", e, ok)
	}

	// A broken file at start still gives -exclude's devices.
	os.WriteFile(path, []byte("{broken"), 0o644)
	w = &excludeWatch{path: path, flags: flags}
	if e, ok := w.load(); !ok || !e.Has(ext, nil) {
		t.Errorf("broken settings at start: %v, %v", e, ok)
	}
}
