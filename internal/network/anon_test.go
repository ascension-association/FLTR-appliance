package network

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/conntrack"
	"github.com/ascension-association/FLTR-appliance/internal/filter"
)

type fakeAnonBlocker struct{ blocked []netip.Addr }

func (b *fakeAnonBlocker) AddIPs(ips []netip.Addr) error {
	b.blocked = append(b.blocked, ips...)
	return nil
}

func (b *fakeAnonBlocker) RemoveIPs(ips []netip.Addr) error {
	b.blocked = slices.DeleteFunc(b.blocked, func(a netip.Addr) bool { return slices.Contains(ips, a) })
	return nil
}

func TestAnonWatch(t *testing.T) {
	list, err := filter.ParseAnonSet(strings.NewReader("5.6.7.0/24\n9.9.9.9\n157.240.196.199\n52.1.2.3\n44.1.1.1\n"))
	if err != nil {
		t.Fatal(err)
	}
	fb := &fakeAnonBlocker{}
	var events []BlockEvent
	now := time.Date(2026, 12, 15, 18, 0, 0, 0, time.UTC)
	var conns []conntrack.Conn
	w := newAnonWatch(fb, func(e BlockEvent) { events = append(events, e) }, []netip.Addr{netip.MustParseAddr("9.9.9.9")})
	w.now = func() time.Time { return now }
	w.dump = func() ([]conntrack.Conn, error) { return conns, nil }
	w.local = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.168.1.2")} }
	w.nat64 = filter.WellKnownNAT64
	w.sweep() // no list yet: nothing happens
	w.setList(list)

	conn := func(client, server string, bytes uint64) conntrack.Conn {
		return conntrack.Conn{Proto: 17, Client: netip.MustParseAddrPort(client), Server: netip.MustParseAddrPort(server), BytesIn: bytes}
	}
	// An app looked up a name that's on a cloud address the list has.
	w.lookup(filter.Lookup{Client: netip.MustParseAddr("192.168.1.10"), Name: "game.example", Addrs: []netip.Addr{netip.MustParseAddr("52.1.2.3")}})
	conns = []conntrack.Conn{
		conn("192.168.1.10:5000", "5.6.7.8:51820", 5<<20),            // a VPN tunnel, busy: blocked now
		conn("192.168.1.11:5001", "44.1.1.1:443", 1000),              // listed, little traffic so far
		conn("192.168.1.10:5002", "52.1.2.3:443", 50<<20),            // listed, but reached by name
		conn("192.168.1.10:5003", "9.9.9.9:443", 50<<20),             // listed, but never blocked
		conn("192.168.1.10:5007", "157.240.196.199:3478", 50<<20),    // listed, but Meta's
		conn("192.168.1.2:5004", "5.6.7.9:443", 50<<20),              // the appliance's own
		conn("192.168.1.12:5005", "8.8.8.8:443", 50<<20),             // not listed
		conn("[2001:db8::12]:5006", "[64:ff9b::506:70a]:443", 2<<20), // 5.6.7.10 through NAT64
	}
	w.sweep()
	got := slices.Clone(fb.blocked)
	slices.SortFunc(got, netip.Addr.Compare)
	if want := []netip.Addr{netip.MustParseAddr("5.6.7.8"), netip.MustParseAddr("5.6.7.10")}; !slices.Equal(got, want) {
		t.Fatalf("blocked %v, want %v", got, want)
	}
	if len(events) != 2 || !events[0].Proxy || events[0].Category != "VPNs & proxies" || events[0].Client != "192.168.1.10" ||
		events[0].Host != "5.6.7.8" || events[0].Proto != "udp" || events[0].Port != 51820 {
		t.Errorf("events = %+v", events)
	}

	// The quiet connection is still open a minute later: it's real.
	now = now.Add(time.Minute)
	w.sweep()
	if !slices.Contains(fb.blocked, netip.MustParseAddr("44.1.1.1")) || len(events) != 3 {
		t.Errorf("after a second sweep: blocked %v, %d events", fb.blocked, len(events))
	}
	// Blocked once is enough.
	w.sweep()
	if len(events) != 3 {
		t.Errorf("reported again: %+v", events[3:])
	}

	// A device looks a blocked server up by name: an ordinary server after all.
	w.lookup(filter.Lookup{Name: "cdn.example", Addrs: []netip.Addr{netip.MustParseAddr("44.1.1.1")}})
	if slices.Contains(fb.blocked, netip.MustParseAddr("44.1.1.1")) {
		t.Error("still blocked after a DNS answer gave its address")
	}
	// The list drops 5.6.7.0/24: its servers are let go.
	w.setList(mustAnon(t, "44.1.1.1\n"))
	if slices.Contains(fb.blocked, netip.MustParseAddr("5.6.7.8")) || slices.Contains(fb.blocked, netip.MustParseAddr("5.6.7.10")) {
		t.Errorf("blocked %v after the list dropped them", fb.blocked)
	}

	// A day after the lookup, the address isn't known by name any more.
	now = now.Add(anonNamedFor)
	w.setList(list)
	conns = []conntrack.Conn{conn("192.168.1.10:5002", "52.1.2.3:443", 50<<20)}
	w.sweep()
	if !slices.Contains(fb.blocked, netip.MustParseAddr("52.1.2.3")) {
		t.Error("not blocked a day after its address was looked up")
	}
}

func mustAnon(t *testing.T, list string) *filter.AnonSet {
	t.Helper()
	s, err := filter.ParseAnonSet(strings.NewReader(list))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// A full table makes room: a new server is blocked, and the block no
// device has tried for longest is let go, not one still tried.
func TestAnonWatchFull(t *testing.T) {
	list, err := filter.ParseAnonSet(strings.NewReader("5.0.0.0/8\n"))
	if err != nil {
		t.Fatal(err)
	}
	fb := &fakeAnonBlocker{}
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	var conns []conntrack.Conn
	w := newAnonWatch(fb, func(BlockEvent) {}, nil)
	w.now = func() time.Time { return now }
	w.dump = func() ([]conntrack.Conn, error) { return conns, nil }
	w.local = func() []netip.Addr { return nil }
	w.setList(list)

	server := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{5, byte(i >> 16), byte(i >> 8), byte(i)}) }
	conn := func(a netip.Addr) conntrack.Conn {
		return conntrack.Conn{Proto: 17, Client: netip.MustParseAddrPort("192.168.1.10:5000"), Server: netip.AddrPortFrom(a, 443), BytesIn: 2 << 20}
	}
	for i := range maxAnonBlocked {
		conns = append(conns, conn(server(i)))
	}
	w.sweep()
	if len(fb.blocked) != maxAnonBlocked {
		t.Fatalf("blocked %d, want %d", len(fb.blocked), maxAnonBlocked)
	}

	// A minute on, the device still tries the first server, and reaches a new one.
	now = now.Add(time.Minute)
	conns = []conntrack.Conn{conn(server(0)), conn(server(maxAnonBlocked))}
	w.sweep()
	if !slices.Contains(fb.blocked, server(maxAnonBlocked)) {
		t.Error("the new server isn't blocked")
	}
	if !slices.Contains(fb.blocked, server(0)) {
		t.Error("the server still tried was let go")
	}
	if len(fb.blocked) != maxAnonBlocked || len(w.blocked) != maxAnonBlocked {
		t.Errorf("blocked %d (%d tracked), want %d", len(fb.blocked), len(w.blocked), maxAnonBlocked)
	}
}

// A DNS answer that lets a server go while the sweep is blocking it
// doesn't leave the block behind.
func TestAnonWatchReleaseRace(t *testing.T) {
	list, _ := filter.ParseAnonSet(strings.NewReader("5.6.7.8\n"))
	fb := &fakeAnonBlocker{}
	server := netip.MustParseAddr("5.6.7.8")
	var w *anonWatch
	rb := &racingBlocker{fakeAnonBlocker: fb, during: func() {
		w.lookup(filter.Lookup{Name: "app.example", Addrs: []netip.Addr{server}})
	}}
	w = newAnonWatch(rb, func(BlockEvent) {}, nil)
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	w.now = func() time.Time { return now }
	w.local = func() []netip.Addr { return nil }
	w.dump = func() ([]conntrack.Conn, error) {
		return []conntrack.Conn{{Proto: 17, Client: netip.MustParseAddrPort("192.168.1.10:5000"), Server: netip.AddrPortFrom(server, 443), BytesIn: 2 << 20}}, nil
	}
	w.setList(list)
	w.sweep()
	if len(fb.blocked) != 0 {
		t.Errorf("blocked %v after a DNS answer let it go", fb.blocked)
	}
}

// racingBlocker runs during after the RemoveIPs/AddIPs order a release
// racing a block gives: the release's removal first, then the addition.
type racingBlocker struct {
	*fakeAnonBlocker
	during func()
}

func (b *racingBlocker) AddIPs(ips []netip.Addr) error {
	if f := b.during; f != nil {
		b.during = nil
		f() // the release runs (and removes) before the block lands
	}
	return b.fakeAnonBlocker.AddIPs(ips)
}
