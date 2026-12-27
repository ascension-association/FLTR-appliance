package main

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/conntrack"
	"github.com/ascension-association/FLTR-appliance/internal/engine"
	"github.com/ascension-association/FLTR-appliance/internal/history"
	"github.com/ascension-association/FLTR-appliance/internal/network"
)

func TestBandwidth(t *testing.T) {
	l, _ := history.Open(filepath.Join(t.TempDir(), "h"))
	h := history.NewHourly(l)
	home := netip.MustParsePrefix("192.168.1.0/24")
	b := newBandwidth(h, home.Contains, func(a netip.Addr) (string, string) {
		if a.String() == "192.168.1.10" {
			return "alice", "mac aa:bb:cc:dd:ee:01"
		}
		return "", "ip " + a.String()
	})
	b.activeBytes, b.every = 64<<10, time.Minute
	video := conntrack.Conn{ID: 1, Proto: 6, Client: netip.MustParseAddrPort("192.168.1.10:5000"), Server: netip.MustParseAddrPort("142.250.1.1:443")}
	local := conntrack.Conn{ID: 2, Proto: 6, Client: netip.MustParseAddrPort("192.168.1.10:5001"), Server: netip.MustParseAddrPort("192.168.1.20:80")}
	tv := conntrack.Conn{ID: 3, Proto: 17, Client: netip.MustParseAddrPort("192.168.1.31:6000"), Server: netip.MustParseAddrPort("8.8.8.8:443")}
	var conns []conntrack.Conn
	b.dump = func() ([]conntrack.Conn, error) { return conns, nil }

	at := time.Date(2026, 11, 28, 20, 0, 0, 0, time.UTC)
	b.note(engine.Decision{Tuple: engine.Tuple{Proto: 6, Client: video.Client, Server: video.Server}, Host: "rr3---sn-abc.googlevideo.com", Class: "TLS.YouTube"}, at)
	b.note(engine.Decision{Tuple: engine.Tuple{Proto: 17, Client: tv.Client, Server: tv.Server}, Class: "QUIC.Netflix"}, at)

	// The first tick only takes stock.
	video.BytesIn = 5000
	conns = []conntrack.Conn{video, local}
	b.tick(at)
	// Then: the video moves 1 MB more, a new connection 300 bytes.
	video.BytesIn, video.BytesOut = 1_005_000, 1000
	local.BytesIn = 999_999
	tv.BytesOut = 300
	conns = []conntrack.Conn{video, local, tv}
	b.tick(at.Add(time.Minute))
	h.Flush(at.Add(time.Hour))

	es, _ := l.Read(time.Time{}, at.Add(2*time.Hour), "", 10)
	got := map[string]history.Entry{}
	for _, e := range es {
		got[e.Device] = e
	}
	if a := got["mac aa:bb:cc:dd:ee:01"]; a.User != "alice" || a.Bytes != 1_001_000 ||
		len(a.TopDomains) != 1 || a.TopDomains[0].Domain != "googlevideo.com" {
		t.Errorf("alice's phone = %+v (want 1,001,000 bytes, all googlevideo.com; home traffic left out)", a)
	}
	if tvE := got["ip 192.168.1.31"]; tvE.Bytes != 300 || tvE.TopDomains[0].Domain != "8.8.8.8" {
		t.Errorf("the TV = %+v (want 300 bytes to 8.8.8.8)", tvE)
	}
	// Alice's video moved more than activeBytes in the minute: a minute of
	// YouTube, on her own entry. The TV's 300 bytes aren't use.
	if a := got[""]; a.User != "alice" || a.AppSeconds["YouTube"] != 60 || len(a.AppSeconds) != 1 {
		t.Errorf("alice's time = %+v (want 60 s of YouTube)", a)
	}
	if tvE := got["ip 192.168.1.31"]; tvE.AppSeconds != nil {
		t.Errorf("the TV's time = %v (want none)", tvE.AppSeconds)
	}
}

func TestBandwidthSites(t *testing.T) {
	l, _ := history.Open(filepath.Join(t.TempDir(), "h"))
	h := history.NewHourly(l)
	home := netip.MustParsePrefix("192.168.1.0/24")
	b := newBandwidth(h, home.Contains, func(netip.Addr) (string, string) { return "alice", "mac aa:bb:cc:dd:ee:01" })
	conn := func(id uint32, port uint16, server string) conntrack.Conn {
		return conntrack.Conn{ID: id, Proto: 6, Client: netip.AddrPortFrom(netip.MustParseAddr("192.168.1.10"), port), Server: netip.MustParseAddrPort(server)}
	}
	wiki, news, quiet, game := conn(1, 5000, "198.35.26.96:443"), conn(2, 5001, "151.101.1.1:443"), conn(3, 5002, "1.2.3.4:443"), conn(4, 5003, "5.6.7.8:443")
	at := time.Date(2026, 11, 28, 20, 0, 0, 0, time.UTC)
	note := func(c conntrack.Conn, host, class string) {
		b.note(engine.Decision{Tuple: engine.Tuple{Proto: 6, Client: c.Client, Server: c.Server}, Host: host, Class: class}, at)
	}
	note(wiki, "en.wikipedia.org", "TLS")
	note(news, "www.bbc.co.uk", "QUIC")
	note(quiet, "tiny.example.com", "TLS")
	note(game, "api.roblox.com", "TLS.Roblox")
	var conns []conntrack.Conn
	b.dump = func() ([]conntrack.Conn, error) { return conns, nil }
	conns = []conntrack.Conn{wiki, news, quiet, game}
	b.tick(at)
	wiki.BytesIn, news.BytesIn, quiet.BytesIn, game.BytesIn = 200_000, 100_000, 1000, 500_000
	conns = []conntrack.Conn{wiki, news, quiet, game}
	b.tick(at.Add(time.Minute))
	h.Flush(at.Add(time.Hour))

	es, _ := l.Read(time.Time{}, at.Add(2*time.Hour), "", 10)
	for _, e := range es {
		if e.User != "alice" || e.Device != "" {
			continue
		}
		want := map[string]int64{"wikipedia.org": 60, "bbc.co.uk": 60}
		if len(e.SiteSeconds) != len(want) || e.SiteSeconds["wikipedia.org"] != 60 || e.SiteSeconds["bbc.co.uk"] != 60 {
			t.Errorf("site_seconds = %v, want %v (Roblox is an app; tiny.example.com moved too little)", e.SiteSeconds, want)
		}
		return
	}
	t.Fatalf("no entry for alice's time in %+v", es)
}

// A connection FLTR saw no name for is named by the lookup that gave its
// server, and lookups go into the history by site.
func TestBandwidthNamesByLookup(t *testing.T) {
	l, _ := history.Open(filepath.Join(t.TempDir(), "h"))
	h := history.NewHourly(l)
	home := netip.MustParsePrefix("192.168.1.0/24")
	b := newBandwidth(h, home.Contains, func(netip.Addr) (string, string) { return "alice", "mac aa:bb:cc:dd:ee:01" })
	at := time.Date(2026, 11, 28, 20, 0, 0, 0, time.UTC)
	lookedUp(b, h, network.NetEvent{
		Kind: network.EventLookups, Client: "192.168.1.10",
		Lookups: map[string]int{"en.wikipedia.org": 3, "upload.wikimedia.org": 1, "www.wikipedia.org": 2},
		Addrs:   map[string][]string{"en.wikipedia.org": {"198.35.26.96"}},
	}, at)
	// An app (or ECH) sent no name: TLS with no host.
	c := conntrack.Conn{ID: 1, Proto: 6, Client: netip.MustParseAddrPort("192.168.1.10:5000"), Server: netip.MustParseAddrPort("198.35.26.96:443")}
	b.note(engine.Decision{Tuple: engine.Tuple{Proto: 6, Client: c.Client, Server: c.Server}, Class: "TLS"}, at)
	var conns []conntrack.Conn
	b.dump = func() ([]conntrack.Conn, error) { return conns, nil }
	conns = []conntrack.Conn{c}
	b.tick(at)
	c.BytesIn = 200_000
	conns = []conntrack.Conn{c}
	b.tick(at.Add(time.Minute))
	h.Flush(at.Add(time.Hour))

	es, _ := l.Read(time.Time{}, at.Add(2*time.Hour), "", 10)
	var dev, person history.Entry
	for _, e := range es {
		if e.Device != "" {
			dev = e
		} else {
			person = e
		}
	}
	if len(dev.TopDomains) != 1 || dev.TopDomains[0].Domain != "wikipedia.org" {
		t.Errorf("top domains = %+v, want wikipedia.org (from the lookup), not the address", dev.TopDomains)
	}
	if person.SiteSeconds["wikipedia.org"] != 60 {
		t.Errorf("site seconds = %v, want a minute on wikipedia.org", person.SiteSeconds)
	}
	want := []history.DomainCount{{Domain: "wikipedia.org", Count: 5}, {Domain: "wikimedia.org", Count: 1}}
	if len(dev.TopLookups) != 2 || dev.TopLookups[0] != want[0] || dev.TopLookups[1] != want[1] {
		t.Errorf("top lookups = %+v, want %+v", dev.TopLookups, want)
	}
}

// A phone charging at night updates its apps and backs up its photos: none
// of that is someone online, so tick doesn't return it for night activity.
func TestBandwidthBackgroundNotAwake(t *testing.T) {
	l, _ := history.Open(filepath.Join(t.TempDir(), "h"))
	h := history.NewHourly(l)
	home := netip.MustParsePrefix("192.168.1.0/24")
	b := newBandwidth(h, home.Contains, func(netip.Addr) (string, string) { return "ben", "mac aa:bb:cc:dd:ee:04" })
	at := time.Date(2026, 12, 19, 23, 48, 0, 0, time.UTC)
	conn := func(id uint32, port uint16, server, host string) conntrack.Conn {
		c := conntrack.Conn{ID: id, Proto: 6, Client: netip.AddrPortFrom(netip.MustParseAddr("192.168.1.40"), port), Server: netip.MustParseAddrPort(server)}
		b.note(engine.Decision{Tuple: engine.Tuple{Proto: 6, Client: c.Client, Server: c.Server}, Host: host, Class: "TLS"}, at)
		return c
	}
	update := conn(1, 5000, "142.250.1.10:443", "r2---sn-abc.gvt1.com")         // an app update from the store
	backup := conn(2, 5001, "142.250.1.11:443", "photosdata-pa.googleapis.com") // photo backup
	video := conn(3, 5002, "142.250.1.12:443", "rr3---sn-abc.googlevideo.com")
	var conns []conntrack.Conn
	b.dump = func() ([]conntrack.Conn, error) { return conns, nil }
	conns = []conntrack.Conn{update, backup}
	b.tick(at)
	update.BytesIn, backup.BytesOut = 40<<20, 8<<20
	conns = []conntrack.Conn{update, backup}
	awake, err := b.tick(at.Add(time.Minute))
	if err != nil || awake.all[[2]string{"ben", "mac aa:bb:cc:dd:ee:04"}] != 0 {
		t.Errorf("updates and backup = %v, %v; want nothing", awake, err)
	}
	// They still count as bandwidth; a video is someone online.
	video.BytesIn = 3 << 20
	conns = []conntrack.Conn{update, backup, video}
	awake, _ = b.tick(at.Add(2 * time.Minute))
	if n := awake.all[[2]string{"ben", "mac aa:bb:cc:dd:ee:04"}]; n != 3<<20 {
		t.Errorf("with a video, %d bytes awake; want %d", n, 3<<20)
	}
}

// A phone's Wi-Fi calling tunnel sends no name and outlasts the lookup that
// gave its server: calls still aren't time online.
func TestBandwidthWiFiCalling(t *testing.T) {
	l, _ := history.Open(filepath.Join(t.TempDir(), "h"))
	home := netip.MustParsePrefix("192.168.1.0/24")
	b := newBandwidth(history.NewHourly(l), home.Contains, func(netip.Addr) (string, string) { return "alice", "mac aa:bb:cc:dd:ee:01" })
	call := conntrack.Conn{ID: 1, Proto: 17, Client: netip.MustParseAddrPort("192.168.1.10:4500"), Server: netip.MustParseAddrPort("208.54.1.1:4500")}
	b.dump = func() ([]conntrack.Conn, error) { return []conntrack.Conn{call}, nil }
	at := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	b.tick(at)
	b.learn(call.Client.Addr(), map[string][]string{"epdg.epc.mnc260.mcc310.pub.3gppnetwork.org": {"208.54.1.1"}}, at)
	for i := 1; i <= 30; i++ {
		call.BytesIn += 500_000
		moved, err := b.tick(at.Add(time.Duration(i) * time.Minute))
		if err != nil || len(moved.all) != 0 || len(moved.counted) != 0 {
			t.Fatalf("minute %d: moved %v, %v; want nothing", i, moved, err)
		}
	}
	got := movedByGroup(map[[2]string]int64{{"alice", "mac 1"}: 2, {"alice", "mac 2"}: 3, {"", "mac 3"}: 9})
	if len(got) != 1 || got["user:alice"] != 5 {
		t.Errorf("movedByGroup = %v, want alice's 5", got)
	}
}

// Any site counts toward screen time; an app a parent left out doesn't, also
// when only a lookup names it.
func TestBandwidthCounted(t *testing.T) {
	home := netip.MustParsePrefix("192.168.1.0/24")
	b := newBandwidth(nil, home.Contains, func(netip.Addr) (string, string) { return "alice", "mac aa:bb:cc:dd:ee:01" })
	b.notCounted = func(app string) bool { return app == "WhatsAppCall" || app == "NetFlix" }
	b.hostApp = func(host string) string {
		if host == "www.netflix.com" {
			return "NetFlix"
		}
		return ""
	}
	at := time.Date(2026, 12, 26, 15, 0, 0, 0, time.UTC)
	k := [2]string{"alice", "mac aa:bb:cc:dd:ee:01"}
	lookedUp(b, nil, network.NetEvent{
		Kind: network.EventLookups, Client: "192.168.1.10",
		Lookups: map[string]int{"www.netflix.com": 1}, Addrs: map[string][]string{"www.netflix.com": {"1.1.1.3"}},
	}, at)
	var conns []conntrack.Conn
	b.dump = func() ([]conntrack.Conn, error) { return conns, nil }
	b.tick(at)
	for i, c := range []struct {
		server, host, class string
		counts              bool
	}{
		{"1.1.1.1:443", "school.example.org", "TLS", true},
		{"1.1.1.2:3478", "", "STUN.WhatsAppCall", false},
		{"1.1.1.3:443", "", "", false}, // named by the lookup
		{"1.1.1.4:443", "", "", true},  // nothing known about it
		{"1.1.1.5:443", "chatgpt.com", "TLS.ChatGPT", true},
		{"1.1.1.6:443", "photosdata-pa.googleapis.com", "TLS", false}, // photo backup
	} {
		conn := conntrack.Conn{ID: uint32(i + 1), Proto: 6, Client: netip.MustParseAddrPort("192.168.1.10:5000"), Server: netip.MustParseAddrPort(c.server), BytesIn: 100_000}
		b.note(engine.Decision{Tuple: engine.Tuple{Proto: 6, Client: conn.Client, Server: conn.Server}, Host: c.host, Class: c.class}, at)
		conns = []conntrack.Conn{conn}
		moved, err := b.tick(at.Add(time.Duration(i+1) * time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if got := moved.counted[k] == 100_000; got != c.counts {
			t.Errorf("%s %s %s: counted %d bytes, want counts %v", c.server, c.host, c.class, moved.counted[k], c.counts)
		}
	}
}
