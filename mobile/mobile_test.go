package mobile

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/ascension-association/FLTR-appliance/internal/filter"
)

// fakeLists serves every list URL: OISD Big blocks blocked.example, the
// others list a domain of their own; it counts the requests.
type fakeLists struct{ n int }

func (f *fakeLists) RoundTrip(r *http.Request) (*http.Response, error) {
	f.n++
	if r.Header.Get("If-Modified-Since") != "" {
		return &http.Response{StatusCode: http.StatusNotModified, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	}
	body := "other-" + strings.NewReplacer("/", "-", ":", "-", ".", "-").Replace(r.URL.Path) + ".example\n"
	if r.URL.String() == filter.OISDBig {
		body = "||blocked.example^\n"
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

// packetQuery is an IPv4 packet from the client to the resolver asking for name.
func packetQuery(t *testing.T, server, name string) []byte {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	b, _ := m.Pack()
	udp := make([]byte, 8+len(b))
	udp[0], udp[1] = 0x9c, 0x40 // port 40000
	udp[3] = 53
	udp[4], udp[5] = byte(len(udp)>>8), byte(len(udp))
	copy(udp[8:], b)
	ip := make([]byte, 20+len(udp))
	ip[0] = 0x45
	ip[2], ip[3] = byte(len(ip)>>8), byte(len(ip))
	ip[8], ip[9] = 64, 17
	src, dst := netip.MustParseAddr(ClientV4).As4(), netip.MustParseAddr(server).As4()
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	copy(ip[20:], udp)
	return ip
}

func answer(t *testing.T, vpn *os.File, name string) *dns.Msg {
	t.Helper()
	return answerFrom(t, vpn, ResolverV4, name)
}

// answerFrom is the answer to a lookup of name sent to server.
func answerFrom(t *testing.T, vpn *os.File, server, name string) *dns.Msg {
	t.Helper()
	if _, err := vpn.Write(packetQuery(t, server, name)); err != nil {
		t.Fatal(err)
	}
	vpn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2000)
	n, err := vpn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	m := new(dns.Msg)
	if err := m.Unpack(buf[28:n]); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestBlockedRoutes(t *testing.T) {
	routes := strings.Fields(BlockedRoutes())
	if len(routes) != len(filter.OperaRanges)+len(operaDNS) {
		t.Errorf("BlockedRoutes = %v", routes)
	}
	for _, r := range routes {
		// Android refuses a route with host bits set.
		if p, err := netip.ParsePrefix(r); err != nil || p != p.Masked() {
			t.Errorf("route %q: %v", r, err)
		}
		for _, u := range Upstreams {
			if netip.MustParsePrefix(r).Contains(netip.MustParseAddrPort(u).Addr()) {
				t.Errorf("route %s covers upstream %s", r, u)
			}
		}
	}
}

func TestProtection(t *testing.T) {
	dir := t.TempDir()
	p := NewProtection(dir)
	fake := &fakeLists{}
	p.lists.client.Transport = fake
	if p.ListsUpdated() != 0 {
		t.Error("lists updated before any download")
	}
	if failed, err := p.RefreshLists(); failed != 0 || err != nil {
		t.Fatalf("RefreshLists = %d, %v", failed, err)
	}
	if p.Domains() < int64(len(listURLs())) || p.ListsUpdated() == 0 {
		t.Fatalf("after a refresh: %d domains, updated %d", p.Domains(), p.ListsUpdated())
	}
	var cats map[string]int64
	if err := json.Unmarshal([]byte(p.Categories()), &cats); err != nil {
		t.Fatal(err)
	}
	var sum int64
	for _, n := range cats {
		sum += n
	}
	if sum != p.Domains() || cats["Adult content"] == 0 {
		t.Errorf("categories %v add up to %d, want %d", cats, sum, p.Domains())
	}
	// Fresh lists aren't downloaded again; a restart reads them from disk.
	n := fake.n
	p.RefreshLists()
	if fake.n != n {
		t.Errorf("fresh lists downloaded again: %d requests", fake.n-n)
	}
	if got := NewProtection(dir).Domains(); got != p.Domains() {
		t.Errorf("after a restart: %d domains, want %d", got, p.Domains())
	}

	// A VPN: one end for the filter, the other plays the phone.
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	syscall.SetNonblock(fds[1], true)
	vpn := os.NewFile(uintptr(fds[1]), "phone")
	defer vpn.Close()
	if err := p.Start(fds[0], 1500); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()

	if m := answer(t, vpn, "www.blocked.example"); m.Rcode != dns.RcodeNameError {
		t.Errorf("blocked name: %v", m)
	}
	if got := p.BlockedToday(); got != 1 {
		t.Errorf("BlockedToday = %d, want 1", got)
	}
	if m := answer(t, vpn, "server4.operamini.com"); m.Rcode != dns.RcodeNameError {
		t.Errorf("Opera Mini's proxy: %v", m)
	}
	if m := answer(t, vpn, filter.TestPage); m.Rcode != dns.RcodeNameError {
		t.Errorf("FLTR's test page: %v", m)
	}

	// Opera Mini asks its own DNS servers when a site is blocked.
	for _, server := range operaDNS {
		if m := answerFrom(t, vpn, server.String(), "server4.operamini.com"); m.Rcode != dns.RcodeNameError {
			t.Errorf("a blocked site asked of %v: %v", server, m)
		}
	}

	// At home, lookups go to the appliance, unfiltered.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	home := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)})
		w.WriteMsg(m)
	})}
	go home.ActivateAndServe()
	defer home.Shutdown()
	p.SetHomeResolver(pc.LocalAddr().String())
	if m := answer(t, vpn, "www.blocked.example"); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
		t.Errorf("at home: %v", m)
	}
	p.SetHomeResolver("")
	if m := answer(t, vpn, "www.blocked.example"); m.Rcode != dns.RcodeNameError {
		t.Errorf("away again: %v", m)
	}

	// The count survives a restart.
	p.Stop()
	if got := NewProtection(dir).BlockedToday(); got != 6 {
		t.Errorf("BlockedToday after a restart = %d, want 6", got)
	}
}
