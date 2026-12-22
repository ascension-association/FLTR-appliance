package main

import (
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/api"
	"github.com/ascension-association/FLTR-appliance/internal/conntrack"
)

// scanFixture is a home with a smart plug (192.168.1.20) and Sam's laptop
// (192.168.1.30).
type scanFixture struct {
	w       *scanWatch
	prot    *protection
	held    []netip.Addr
	allowed map[netip.Addr][]netip.Addr
}

const plugMAC = "aa:bb:cc:dd:ee:20"

func newScanFixture(t *testing.T, dir string) *scanFixture {
	f := &scanFixture{prot: newProtection("", time.Now), allowed: map[netip.Addr][]netip.Addr{}}
	w := newScanWatch(f.prot, filepath.Join(dir, "scan.json"))
	home := netip.MustParsePrefix("192.168.1.0/24")
	w.home = home.Contains
	w.own = func() map[netip.Addr]bool { return nil }
	w.loc = func() *time.Location { return time.UTC }
	w.whose = func(ip netip.Addr) (string, string) {
		switch ip.String() {
		case "192.168.1.20":
			return "", "mac " + plugMAC
		case "192.168.1.30":
			return "sam", "mac aa:bb:cc:dd:ee:30"
		}
		return "", "ip " + ip.String()
	}
	w.names = func() map[string]string {
		return map[string]string{"mac " + plugMAC: "Living room plug", "mac aa:bb:cc:dd:ee:30": "laptop"}
	}
	w.smart = func(mac string) bool { return mac == plugMAC }
	w.addrsOf = func(mac string) []netip.Addr {
		if mac == plugMAC {
			return []netip.Addr{netip.MustParseAddr("192.168.1.20")}
		}
		return nil
	}
	w.lookedUp = func(netip.Addr) []netip.Addr { return []netip.Addr{netip.MustParseAddr("34.1.1.1")} }
	w.hold = func(a []netip.Addr) error { f.held = slices.Clone(a); return nil }
	w.allow = func(c netip.Addr, s []netip.Addr, _ time.Duration) error {
		f.allowed[c] = append(f.allowed[c], s...)
		return nil
	}
	f.w = w
	return f
}

// minute makes a conntrack table: client's one answered connection to its
// cloud, and n unanswered ones to different addresses on port.
func minute(client string, n int, port uint16) []conntrack.Conn {
	c := netip.MustParseAddr(client)
	conns := []conntrack.Conn{{Proto: 6, Client: netip.AddrPortFrom(c, 40000), Server: netip.MustParseAddrPort("34.1.1.1:443"), BytesIn: 5000}}
	for i := range n {
		server := netip.AddrFrom4([4]byte{45, 10, byte(i / 250), byte(i%250 + 1)})
		conns = append(conns, conntrack.Conn{Proto: 6, Client: netip.AddrPortFrom(c, uint16(41000+i)), Server: netip.AddrPortFrom(server, port)})
	}
	return conns
}

func (f *scanFixture) events() []api.Event {
	_, evs := f.prot.report()
	return slices.DeleteFunc(evs, func(e api.Event) bool { return e.Kind != eventManyAddresses })
}

func TestScanSmartHomeHeld(t *testing.T) {
	dir := t.TempDir()
	f := newScanFixture(t, dir)
	at := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	f.w.saw(minute("192.168.1.20", 40, 23), at)
	if len(f.events()) != 0 || len(f.held) != 0 {
		t.Fatal("one minute was enough")
	}
	f.w.saw(minute("192.168.1.20", 40, 23), at.Add(time.Minute))
	evs := f.events()
	if len(evs) != 1 || !evs[0].Held || evs[0].Addresses != 80 || evs[0].Minutes != 2 || evs[0].MAC != plugMAC ||
		!slices.Equal(evs[0].Ports, []int{23}) {
		t.Fatalf("events = %+v", evs)
	}
	want := "Living room plug tried to reach 80 addresses on the internet in 2 minutes, which ordinary smart home devices don't do. " +
		"FLTR is keeping it to its usual sites. Check it for updates, or reset it."
	if evs[0].Message != want {
		t.Errorf("message = %q", evs[0].Message)
	}
	plug := netip.MustParseAddr("192.168.1.20")
	if !slices.Equal(f.held, []netip.Addr{plug}) || !slices.Contains(f.allowed[plug], netip.MustParseAddr("34.1.1.1")) {
		t.Errorf("held %v, allowed %v", f.held, f.allowed)
	}
	// A further minute grows the same event.
	f.w.saw(minute("192.168.1.20", 35, 443), at.Add(2*time.Minute))
	if evs := f.events(); len(evs) != 1 || evs[0].Minutes != 3 || evs[0].Addresses != 115 {
		t.Errorf("after a third minute: %+v", evs)
	}
	// The hold survives a restart, and ends after a quiet day.
	g := newScanFixture(t, dir)
	if _, ok := g.w.heldDevices()[plugMAC]; !ok {
		t.Fatal("the hold was lost on restart")
	}
	g.w.saw(minute("192.168.1.20", 2, 443), at.Add(2*time.Minute+23*time.Hour))
	if len(g.held) != 1 {
		t.Error("let go before a quiet day")
	}
	g.w.saw(minute("192.168.1.20", 2, 443), at.Add(2*time.Minute+scanHoldQuiet))
	if len(g.held) != 0 || len(g.w.heldDevices()) != 0 {
		t.Errorf("still held after a quiet day: %v", g.held)
	}
}

func TestScanOtherDevices(t *testing.T) {
	f := newScanFixture(t, t.TempDir())
	at := time.Date(2026, 12, 21, 20, 0, 0, 0, time.UTC)
	// A game: 60 peers a minute that don't all answer. Under the limit.
	for m := range 5 {
		f.w.saw(minute("192.168.1.30", 60, 3074), at.Add(time.Duration(m)*time.Minute))
	}
	if len(f.events()) != 0 {
		t.Fatalf("a game was reported: %+v", f.events())
	}
	// 120 a minute for 3 minutes: reported, not held.
	for m := range 3 {
		f.w.saw(minute("192.168.1.30", 120, 443), at.Add(time.Duration(10+m)*time.Minute))
	}
	evs := f.events()
	if len(evs) != 1 || evs[0].Held || evs[0].Addresses != 360 || evs[0].User != "sam" || len(f.held) != 0 {
		t.Fatalf("events = %+v, held %v", evs, f.held)
	}
	if !strings.HasPrefix(evs[0].Message, "Sam's laptop tried to reach 360 addresses on the internet in 3 minutes. This can be a game") {
		t.Errorf("message = %q", evs[0].Message)
	}
	// No answer to anything: the router's one-way problem, not a scan.
	f2 := newScanFixture(t, t.TempDir())
	conns := minute("192.168.1.30", 150, 443)
	conns[0].BytesIn = 0
	for m := range 4 {
		f2.w.saw(conns, at.Add(time.Duration(m)*time.Minute))
	}
	if len(f2.events()) != 0 {
		t.Error("one-way traffic was reported as scanning")
	}
}

func TestScanExpectedAndRelease(t *testing.T) {
	f := newScanFixture(t, t.TempDir())
	at := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	f.w.saw(minute("192.168.1.20", 12, 445), at) // worm ports: 10 is enough
	f.w.saw(minute("192.168.1.20", 12, 445), at.Add(time.Minute))
	if len(f.held) != 1 {
		t.Fatal("not held on worm ports")
	}
	if !f.w.release(plugMAC) || len(f.held) != 0 || f.w.release(plugMAC) {
		t.Errorf("release: held %v", f.held)
	}
	f.w.expect(plugMAC, at.Add(2*time.Minute))
	for m := 3; m < 8; m++ {
		f.w.saw(minute("192.168.1.20", 50, 23), at.Add(time.Duration(m)*time.Minute))
	}
	if len(f.held) != 0 || f.events()[0].Minutes != 2 {
		t.Errorf("expected, yet held %v or reported %+v", f.held, f.events())
	}
	// Off with the switch, too.
	g := newScanFixture(t, t.TempDir())
	g.w.on = func() bool { return false }
	for m := range 3 {
		g.w.saw(minute("192.168.1.20", 50, 23), at.Add(time.Duration(m)*time.Minute))
	}
	if len(g.events()) != 0 || len(g.held) != 0 {
		t.Error("reported with threat alerts off")
	}
}

// An address that passes from one held device to another doesn't carry
// what the first one could reach, or the lookups it made.
func TestHeldAddressChangesHands(t *testing.T) {
	x := netip.MustParseAddr("192.168.1.20")
	owner := "aa:bb:cc:00:00:01"
	var revoked, forgotten []netip.Addr
	var allowed []netip.Addr
	w := &scanWatch{state: scanState{Held: map[string]heldDevice{
		"aa:bb:cc:00:00:01": {}, "aa:bb:cc:00:00:02": {},
	}}}
	w.addrsOf = func(mac string) []netip.Addr {
		if mac == owner {
			return []netip.Addr{x}
		}
		return nil
	}
	lookups := map[netip.Addr][]netip.Addr{x: {netip.MustParseAddr("52.1.2.3")}}
	w.lookedUp = func(c netip.Addr) []netip.Addr { return lookups[c] }
	w.hold = func([]netip.Addr) error { return nil }
	w.allow = func(_ netip.Addr, s []netip.Addr, _ time.Duration) error { allowed = s; return nil }
	w.revoke = func(a netip.Addr) error { revoked = append(revoked, a); return nil }
	w.forget = func(a netip.Addr) { forgotten = append(forgotten, a); delete(lookups, a) }

	w.applyLocked()
	w.applyLocked()
	if len(revoked)+len(forgotten) != 0 || len(allowed) != 1 {
		t.Fatalf("same device: revoked %v, forgot %v, allowed %v", revoked, forgotten, allowed)
	}

	owner = "aa:bb:cc:00:00:02"
	w.applyLocked()
	if !slices.Equal(revoked, []netip.Addr{x}) || !slices.Equal(forgotten, []netip.Addr{x}) {
		t.Errorf("after the address changed hands: revoked %v, forgot %v", revoked, forgotten)
	}
	if len(allowed) != 0 {
		t.Errorf("the next device was allowed the last one's lookups: %v", allowed)
	}
}

// Devices held before a restart are held again as soon as restore runs,
// without waiting for a sweep.
func TestScanRestore(t *testing.T) {
	x := netip.MustParseAddr("192.168.1.20")
	var held []netip.Addr
	w := &scanWatch{state: scanState{Held: map[string]heldDevice{plugMAC: {}}}}
	w.addrsOf = func(string) []netip.Addr { return []netip.Addr{x} }
	w.hold = func(a []netip.Addr) error { held = a; return nil }
	w.restore()
	if !slices.Equal(held, []netip.Addr{x}) {
		t.Errorf("held after restore = %v", held)
	}
}
