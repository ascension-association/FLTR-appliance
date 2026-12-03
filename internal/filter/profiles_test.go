package filter

import (
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestProfilesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profiles.json")
	p := NewProfiles(path)
	held, guest := netip.MustParseAddr("192.168.1.30"), netip.MustParseAddr("192.168.1.31")
	if p.Held(held) || p.Guest(guest) {
		t.Fatal("a missing file holds devices")
	}
	if err := WriteDeviceProfiles(path, DeviceProfiles{Held: []netip.Addr{held}, Guests: []netip.Addr{guest}}); err != nil {
		t.Fatal(err)
	}
	p.Reload()
	if !p.Held(held) || p.Held(guest) || !p.Guest(guest) || p.Guest(held) {
		t.Error("profiles not read back")
	}
	if !p.Held(netip.MustParseAddr("::ffff:192.168.1.30")) {
		t.Error("a mapped address isn't matched")
	}
}

func TestResolverHeldAndGuest(t *testing.T) {
	s := NewSafeSearch() // no upstreams: a forwarded query fails with SERVFAIL
	bl := NewBlocklist()
	bl.AddFrom(hagezi+"gambling-onlydomains.txt", "bet.example")
	bl.LoadReaderFrom(hagezi+"nsfw-onlydomains.txt", strings.NewReader("adult.example\n"))
	s.SetBlocklist(bl)
	s.SetLocalNames([]string{"my.fltr.us"}, func() netip.Addr { return netip.MustParseAddr("192.168.1.2") })
	s.SetProfiles(
		func(c netip.Addr) bool { return c.String() == "192.168.1.30" },
		func(c netip.Addr) bool { return c.String() == "192.168.1.31" },
	)
	ask := func(from, name string, qtype uint16) *dns.Msg {
		w := &fakeWriter{remote: &net.UDPAddr{IP: net.ParseIP(from), Port: 5353}}
		q := new(dns.Msg)
		q.SetQuestion(name, qtype)
		s.handler(w, q)
		return w.msg
	}
	// Held: everything answers with FLTR's address, uncached.
	for _, name := range []string{"connectivitycheck.gstatic.com.", "captive.apple.com.", "bet.example."} {
		m := ask("192.168.1.30", name, dns.TypeA)
		if len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "192.168.1.2" || m.Answer[0].Header().Ttl != 0 {
			t.Errorf("held %s = %v", name, m)
		}
	}
	if m := ask("192.168.1.30", "example.com.", dns.TypeHTTPS); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
		t.Errorf("held HTTPS = %v, want NODATA", m)
	}
	// A guest: gambling isn't blocked (forwarded: SERVFAIL here), adult content is.
	if m := ask("192.168.1.31", "bet.example.", dns.TypeA); m.Rcode == dns.RcodeNameError {
		t.Error("a guest is blocked from an unlocked category")
	}
	if m := ask("192.168.1.31", "adult.example.", dns.TypeA); m.Rcode != dns.RcodeNameError {
		t.Error("a guest isn't blocked from a locked category")
	}
	// Anyone else: both blocked.
	if m := ask("192.168.1.32", "bet.example.", dns.TypeA); m.Rcode != dns.RcodeNameError {
		t.Error("an ordinary device isn't blocked")
	}
}
