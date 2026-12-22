package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/netinfo"
)

func TestBridgeWatch(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bridge")
	var logged []string
	var s bridgeState
	var routerSide int
	w := &bridgeWatch{
		dir:        dir,
		state:      func() bridgeState { return s },
		logf:       func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) },
		routerSide: func(bridgeState) { routerSide++ },
	}
	step := func(name string, wantErr bool, wantLog string) {
		t.Helper()
		logged = nil
		err := w.check()
		if (err != nil) != wantErr {
			t.Errorf("%s: err = %v, want error %v", name, err, wantErr)
		}
		got := strings.Join(logged, "\n")
		if (wantLog == "") != (got == "") || !strings.Contains(got, wantLog) {
			t.Errorf("%s: logged %q, want %q", name, got, wantLog)
		}
	}
	filter := func(name, want string) {
		t.Helper()
		for _, n := range bridgeSysctls {
			if v, _ := os.ReadFile(filepath.Join(dir, n)); strings.TrimSpace(string(v)) != want {
				t.Errorf("%s: %s = %q, want %s", name, n, v, want)
			}
		}
	}
	br := netinfo.Bridge{Name: "br0", Ports: []string{"eth0", "eth1"}}

	step("no bridge", false, "")
	s = bridgeState{Bridge: br}
	s.Linked = []string{"eth0"}
	step("one port, no br_netfilter", false, "plug in a second cable")
	s.Linked, s.RouterPort, s.InWire = []string{"eth0", "eth1"}, "eth0", true
	step("bridging, no br_netfilter", true, "")

	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range bridgeSysctls {
		os.WriteFile(filepath.Join(dir, n), []byte("0\n"), 0o644)
	}
	step("bridging", false, "br0 bridges eth0 and eth1, with the router alone on eth0")
	filter("bridging", "1")
	step("still bridging", false, "")

	// A device plugged into the second port while the household stays on the
	// router's side: keep steering, with bridge filtering off.
	s.RouterSide, s.InWire = []string{"02:00:00:00:00:10"}, false
	step("devices on the router's side", false, "devices are connected on the router's side (eth0)")
	filter("devices on the router's side", "0")
	if routerSide != 1 {
		t.Errorf("routerSide called %d times, want 1", routerSide)
	}
	s.RouterSide = append(s.RouterSide, "02:00:00:00:00:11")
	step("more devices on the router's side", false, "")

	s.Linked, s.RouterPort, s.RouterSide = []string{"eth1"}, "", nil
	step("cable pulled", false, "plug in a second cable")
	filter("with one port", "0")
	s = bridgeState{}
	step("bridge gone", false, "bridge mode off")

	// Leaving the wire while network protection still runs in bridge mode:
	// bridge filtering stays on until steering runs, so nothing crosses
	// unfiltered in between.
	running := protBridge
	w.running = func() string { return running }
	s = bridgeState{Bridge: br, RouterPort: "eth0", InWire: true}
	s.Linked = []string{"eth0", "eth1"}
	step("bridging again", false, "with the router alone on eth0")
	filter("bridging again", "1")
	s.RouterSide, s.InWire = []string{"02:00:00:00:00:12"}, false
	step("left the wire, bridge mode still running", false, "bridge filtering stays on until steering starts")
	filter("left the wire, bridge mode still running", "1")
	running = protSteering
	step("steering runs", false, "devices are connected on the router's side (eth0)")
	filter("steering runs", "0")
}

func TestTopology(t *testing.T) {
	mac := func(s string) net.HardwareAddr { m, _ := net.ParseMAC(s); return m }
	router, kid, phone := "02:00:00:00:00:01", "02:00:00:00:00:10", "02:00:00:00:00:20"
	br := netinfo.Bridge{Name: "br0", Ports: []string{"eth0", "eth1"}, Linked: []string{"eth0", "eth1"}}
	gw := netip.MustParseAddr("192.168.1.1")
	var fdb map[string]string // MAC -> port
	known, asked := true, 0
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	top := &topology{
		uplink: func() (netinfo.Bridge, netip.Addr, bool) { return br, gw, br.Name != "" },
		learned: func(netinfo.Bridge) ([]netinfo.Learned, error) {
			var ls []netinfo.Learned
			for m, p := range fdb {
				ls = append(ls, netinfo.Learned{MAC: mac(m), Port: p})
			}
			return ls, nil
		},
		gatewayMAC: func(iface string, ip netip.Addr, ask bool) net.HardwareAddr {
			if ask {
				asked++
				fdb[router] = "eth0" // the router's reply teaches the bridge
			}
			if ask || known {
				return mac(router)
			}
			return nil
		},
		now: func() time.Time { return now },
	}
	check := func(name string, wantWire bool, wantSide ...string) {
		t.Helper()
		s := top.state()
		if s.InWire != wantWire || !slices.Equal(s.RouterSide, wantSide) {
			t.Errorf("%s: InWire %v, RouterSide %v; want %v, %v", name, s.InWire, s.RouterSide, wantWire, wantSide)
		}
	}

	fdb = map[string]string{router: "eth0", kid: "eth1", phone: "eth1"}
	check("router alone on its side", true)

	// The household stays on the router's side and a laptop goes into the
	// second port: not bridge mode.
	fdb = map[string]string{router: "eth0", phone: "eth0", kid: "eth1"}
	check("devices on the router's side", false, phone)
	// The phone goes quiet and ages out of the bridge's table: still held.
	delete(fdb, phone)
	now = now.Add(time.Hour)
	check("quiet device on the router's side", false, phone)
	now = now.Add(routerSideHold)
	check("held long enough", true)

	// A device moving behind the appliance doesn't wait out the hold.
	fdb[phone] = "eth0"
	check("phone back on the router's side", false, phone)
	fdb[phone] = "eth1"
	check("phone moved behind the appliance", true)

	// The router's port unknown: ask the router.
	delete(fdb, router)
	known = false
	check("router's port unknown", true)
	if asked != 1 {
		t.Errorf("asked the router %d times, want 1", asked)
	}

	br.Linked = []string{"eth0"}
	check("one cable", false)
	br = netinfo.Bridge{}
	if s := top.state(); s.Name != "" || s.InWire {
		t.Errorf("no bridge: %+v", s)
	}
}
