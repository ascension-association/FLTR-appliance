package filter

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDeviceAllows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allows.json")
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	soon := now.Add(time.Hour)
	phone, other := netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("192.168.1.20")
	a := NewDeviceAllows(path) // no file yet
	a.now = func() time.Time { return now }
	if a.Allowed(phone, "bet365.com") {
		t.Error("allowed without a file")
	}
	if err := WriteDeviceAllows(path, []DeviceAllow{
		{Domain: "Bet365.com.", Clients: []netip.Addr{phone}, Until: &soon},
		{Domain: "school.example", Clients: []netip.Addr{phone, other}},
	}); err != nil {
		t.Fatal(err)
	}
	if !a.Reload() || a.Reload() {
		t.Error("Reload should see the new file once")
	}
	for _, c := range []struct {
		client netip.Addr
		name   string
		want   bool
	}{
		{phone, "bet365.com.", true},
		{phone, "WWW.bet365.com", true},
		{phone, "notbet365.com", false},
		{other, "bet365.com", false},
		{other, "www.school.example", true},
	} {
		if got := a.Allowed(c.client, c.name); got != c.want {
			t.Errorf("Allowed(%s, %s) = %v, want %v", c.client, c.name, got, c.want)
		}
	}
	now = soon
	if a.Allowed(phone, "bet365.com") {
		t.Error("allowed after it expired")
	}

	// A broken file keeps the last good allows.
	os.WriteFile(path, []byte("[{"), 0o644)
	os.Chtimes(path, now, now.Add(time.Minute))
	a.Reload()
	if !a.Allowed(other, "school.example") {
		t.Error("a broken file dropped the allows")
	}
}

func TestResolverAllowsAndLocalName(t *testing.T) {
	s := NewSafeSearch() // no upstreams: a forwarded query fails with SERVFAIL
	bl := NewBlocklist()
	bl.AddFrom(SourceUserBlock, "bet365.com")
	s.SetBlocklist(bl)
	var blocks int
	s.SetOnBlock(func(Block) { blocks++ })
	s.SetAllowed(func(c netip.Addr, name string) bool { return c.String() == "192.168.1.10" })
	s.SetLocalNames([]string{"my.fltr.us", "fltr.home", "fltr.local"}, func() netip.Addr { return netip.MustParseAddr("192.168.1.2") })

	ask := func(from, name string, qtype uint16) *dns.Msg {
		w := &fakeWriter{remote: &net.UDPAddr{IP: net.ParseIP(from), Port: 5353}}
		q := new(dns.Msg)
		q.SetQuestion(name, qtype)
		s.handler(w, q)
		return w.msg
	}
	if m := ask("192.168.1.20", "bet365.com.", dns.TypeA); m.Rcode != dns.RcodeNameError || blocks != 1 {
		t.Errorf("not allowed: rcode %d, blocks %d", m.Rcode, blocks)
	}
	if m := ask("192.168.1.10", "bet365.com.", dns.TypeA); m == nil || m.Rcode == dns.RcodeNameError || blocks != 1 {
		t.Errorf("allowed device was blocked: %v", m)
	}
	for _, name := range []string{"my.fltr.us.", "fltr.home.", "FLTR.local."} {
		m := ask("192.168.1.20", name, dns.TypeA)
		if len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "192.168.1.2" || !m.Authoritative {
			t.Errorf("%s = %v", name, m)
		}
	}
	if m := ask("192.168.1.20", "fltr.local.", dns.TypeAAAA); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
		t.Errorf("fltr.local AAAA = %v, want NODATA", m)
	}
}
