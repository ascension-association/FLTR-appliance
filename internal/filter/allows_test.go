package filter

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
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
		{Domain: "games.example", All: true},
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
		{other, "games.example", true}, // allowed for every device
		{other, "notgames.example", false},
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
	var blocks, allowed int
	s.SetOnBlock(func(b Block) {
		if b.Allowed {
			allowed++
		} else {
			blocks++
		}
	})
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
	if m := ask("192.168.1.10", "bet365.com.", dns.TypeA); m == nil || m.Rcode == dns.RcodeNameError || blocks != 1 || allowed != 1 {
		t.Errorf("allowed device: %v, blocks %d, allowed %d (want 1, 1: the exception is reported)", m, blocks, allowed)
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

func TestLockedListsCantBeAllowed(t *testing.T) {
	s := NewSafeSearch()
	bl := NewBlocklist()
	nsfw := hagezi + "nsfw-onlydomains.txt"
	gambling := hagezi + "gambling-onlydomains.txt"
	// On a gambling list first, so the block is attributed to gambling: the
	// adult list must still lock it.
	bl.AddFrom(gambling, "both.example")
	bl.LoadReaderFrom(nsfw, strings.NewReader("both.example\nadult.example\n"))
	bl.AddFrom(gambling, "bet.example")
	bl.AddFrom(hagezi+"doh-vpn-proxy-bypass-onlydomains.txt", "vpn.example")
	bl.AddFrom(shadow+"Malware", "malware.example")
	bl.AddFrom(NoSafeSearchBlocklist, "search.example")
	s.SetBlocklist(bl)
	var allowedReports int
	s.SetOnBlock(func(b Block) {
		if b.Allowed {
			allowedReports++
		}
	})
	s.SetAllowed(func(netip.Addr, string) bool { return true }) // a parent allowed everything

	ask := func(name string) int {
		w := &fakeWriter{remote: &net.UDPAddr{IP: net.ParseIP("192.168.1.10"), Port: 5353}}
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		s.handler(w, q)
		return w.msg.Rcode
	}
	for _, name := range []string{"adult.example.", "www.adult.example.", "both.example.", "vpn.example.", "malware.example.", "search.example."} {
		if rc := ask(name); rc != dns.RcodeNameError {
			t.Errorf("%s: rcode %d, want NXDOMAIN although allowed", name, rc)
		}
	}
	if rc := ask("bet.example."); rc == dns.RcodeNameError {
		t.Error("an allowed gambling site is still blocked")
	}
	if allowedReports != 1 {
		t.Errorf("allowed reports = %d, want 1 (bet.example only)", allowedReports)
	}

	// Locks survive a reload.
	empty := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer empty.Close()
	bl.Reload([]string{empty.URL}, nil, []DomainSource{{Name: nsfw, Domains: []string{"again.example"}}}, nil)
	if !bl.Locked("x.again.example") || bl.Locked("adult.example") {
		t.Error("Reload didn't swap in the new locked domains")
	}
}
