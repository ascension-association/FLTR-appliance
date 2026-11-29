package filter

import (
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestDescribeList(t *testing.T) {
	for _, u := range append(append([]string{}, DefaultBlocklists...), VPNDomainBlocklists...) {
		if li := DescribeList(u); li.Category == "" || strings.Contains(li.Name, "/") {
			t.Errorf("%s isn't described: %+v", u, li)
		}
	}
	for _, s := range []string{SourceBuiltinBlock, SourceUserBlock, SourceBypass, SourceVPNDomains, SourceForceBlock, SourceForceTracking} {
		if DescribeList(s).Category == "" {
			t.Errorf("source %q isn't described", s)
		}
	}
	if li := DescribeList("https://lists.example.org/kids/block.txt"); li.Name != "lists.example.org/kids/block.txt" || li.Category != "" {
		t.Errorf("unknown list = %+v", li)
	}
}

func TestBlocklistSource(t *testing.T) {
	const quiet, gambling = "https://small.oisd.nl/", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling-onlydomains.txt"
	b := NewBlocklist()
	b.LoadReaderFrom(quiet, strings.NewReader("||ads.example^\n||bet.example^\n"))
	b.LoadReaderFrom(gambling, strings.NewReader("bet.example\ncasino.example\n"))
	b.AddFrom(SourceUserBlock, "casino.example") // already listed: first noticeable list kept
	b.ForceBlockFrom(SourceForceBlock, "vpn.allowed.example")
	b.Allow("allowed.example")
	b.Add("plain.example")

	for name, want := range map[string]string{
		"www.bet.example.":        gambling + " bet.example", // a noticeable list beats a quiet one
		"ads.example":             quiet + " ads.example",    // only on the quiet list
		"casino.example":          gambling + " casino.example",
		"vpn.allowed.example":     SourceForceBlock + " vpn.allowed.example",
		"x.vpn.allowed.example":   SourceForceBlock + " vpn.allowed.example",
		"plain.example":           " plain.example",
		"allowed.example":         "",
		"something.other.example": "",
	} {
		src, entry, ok := b.Source(name)
		got := ""
		if ok {
			got = src + " " + entry
		}
		if got != want {
			t.Errorf("Source(%q) = %q, want %q", name, got, want)
		}
		if b.Blocked(name) != (want != "") {
			t.Errorf("Blocked(%q) disagrees with Source", name)
		}
	}
}

func TestBlocklistReloadSources(t *testing.T) {
	b := NewBlocklist()
	b.ForceBlockFrom(SourceForceBlock, "forced.example")
	// No URLs reachable in tests: an unreachable one fails and is skipped.
	b.Reload([]string{"http://127.0.0.1:1/list"}, nil, []DomainSource{
		{Name: SourceUserBlock, Domains: []string{"mine.example"}},
		{Name: "force", Domains: []string{"skipped.example"}, Force: true},
	}, []string{"allowed.example"})
	if src, _, ok := b.Source("mine.example"); !ok || src != SourceUserBlock {
		t.Errorf("mine.example: %q, %v", src, ok)
	}
	if b.Blocked("skipped.example") {
		t.Error("Reload added a Force source's domains")
	}
	if src, _, _ := b.Source("forced.example"); src != SourceForceBlock {
		t.Errorf("forced.example lost its source across Reload: %q", src)
	}
}

// fakeWriter is a dns.ResponseWriter that records the reply.
type fakeWriter struct {
	dns.ResponseWriter
	remote net.Addr
	msg    *dns.Msg
}

func (w *fakeWriter) RemoteAddr() net.Addr      { return w.remote }
func (w *fakeWriter) WriteMsg(m *dns.Msg) error { w.msg = m; return nil }

func TestResolverReportsBlocks(t *testing.T) {
	s := NewSafeSearch()
	bl := NewBlocklist()
	bl.AddFrom(SourceUserBlock, "bet.example")
	s.SetBlocklist(bl)
	var got []Block
	s.SetOnBlock(func(b Block) { got = append(got, b) })

	w := &fakeWriter{remote: &net.UDPAddr{IP: net.ParseIP("192.168.1.10"), Port: 5353}}
	q := new(dns.Msg)
	q.SetQuestion("WWW.Bet.Example.", dns.TypeA)
	s.handler(w, q)
	if w.msg == nil || w.msg.Rcode != dns.RcodeNameError {
		t.Fatalf("reply = %v, want NXDOMAIN", w.msg)
	}
	want := Block{Client: netip.MustParseAddr("192.168.1.10"), Name: "www.bet.example", List: SourceUserBlock, Entry: "bet.example"}
	if len(got) != 1 || got[0] != want {
		t.Errorf("blocks = %+v, want %+v", got, want)
	}
}
