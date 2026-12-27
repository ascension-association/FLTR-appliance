package filter

import (
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestCheck(t *testing.T) {
	up := freeAddr(t)
	answers := map[string]string{
		"fine.example.":               "192.0.2.1",
		"allowed.example.":            "192.0.2.2",
		"abroad.example.":             "198.51.100.7",
		"zero.example.":               "0.0.0.0",
		"forcesafesearch.google.com.": "192.0.2.3",
	}
	srv := &dns.Server{Addr: up, Net: "udp", Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		ip, ok := answers[q.Name]
		switch {
		case q.Name == "broken.example.":
			m.Rcode = dns.RcodeServerFailure
		case !ok:
			m.Rcode = dns.RcodeNameError
		case q.Qtype == dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP(ip)})
		}
		w.WriteMsg(m)
	})}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go srv.ListenAndServe()
	defer srv.Shutdown()
	<-started

	bl := NewBlocklist()
	gambling, adult := hagezi+"gambling-onlydomains.txt", hagezi+"nsfw-onlydomains.txt"
	bl.LoadReaderFrom(gambling, strings.NewReader("bet.example\nallowed.example\nwww.only.example\n"))
	bl.LoadReaderFrom(adult, strings.NewReader("adult.example\n"))
	path := filepath.Join(t.TempDir(), "allows.json")
	one := netip.MustParseAddr("192.168.1.10")
	if err := WriteDeviceAllows(path, []DeviceAllow{
		{Domain: "allowed.example", All: true},
		{Domain: "adult.example", All: true},
		{Domain: "bet.example", Clients: []netip.Addr{one}}, // on one device only
	}); err != nil {
		t.Fatal(err)
	}

	s := NewSafeSearch(up)
	s.SetBlocklist(bl)
	s.SetAllowed(NewDeviceAllows(path).Allowed)
	s.SetOnBlock(func(b Block) { t.Errorf("checking was reported as a block: %+v", b) })
	s.SetOnLookup(func(l Lookup) { t.Errorf("checking was reported as a lookup: %+v", l) })
	abroad := func(a netip.Addr) bool { return a.String() == "198.51.100.7" }

	for name, want := range map[string]SiteCheck{
		"fine.example":    {Host: "fine.example"},
		"sub.bet.example": {Host: "sub.bet.example", Blocked: true, List: "HaGeZi Gambling", Category: "Gambling", Entry: "bet.example"},
		"only.example":    {Host: "www.only.example", Blocked: true, List: "HaGeZi Gambling", Category: "Gambling", Entry: "www.only.example"},
		"allowed.example": {Host: "allowed.example", Allowed: true, List: "HaGeZi Gambling", Category: "Gambling", Entry: "allowed.example"},
		"Adult.example.":  {Host: "adult.example", Blocked: true, Locked: true, List: "HaGeZi NSFW", Category: "Adult content", Entry: "adult.example"},
		"abroad.example":  {Host: "abroad.example", Blocked: true, AddressBlocked: true},
		"nosuch.example":  {Host: "nosuch.example", NoAddress: true},
		"zero.example":    {Host: "zero.example", NoAddress: true},
		"broken.example":  {Host: "broken.example", Unknown: true},
		"www.google.com":  {Host: "www.google.com", SafeSearch: true},
	} {
		if got := s.Check(name, abroad); got != want {
			t.Errorf("Check(%s)\n got %+v\nwant %+v", name, got, want)
		}
	}
}

func TestInRanges(t *testing.T) {
	b := &IPBlocker{}
	b.cur4, b.cur6 = buildIntervals([]netip.Prefix{netip.MustParsePrefix("5.1.0.0/16"), netip.MustParsePrefix("2a00:1::/32")})
	for a, want := range map[string]bool{"5.0.255.255": false, "5.1.0.0": true, "5.1.255.255": true, "5.2.0.0": false, "2a00:1::5": true, "2a00:2::5": false} {
		if got := b.InRanges(netip.MustParseAddr(a)); got != want {
			t.Errorf("InRanges(%s) = %v", a, got)
		}
	}
}
