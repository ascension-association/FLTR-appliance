package mdns

import (
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
)

func TestReply(t *testing.T) {
	addr := netip.MustParseAddr("192.168.1.2")
	r := &Responder{Name: "fltr.local", Addr: func() netip.Addr { return addr }}
	name := "fltr.local."
	ask := func(qname string, qtype uint16, qclass uint16, port int) (*dns.Msg, *net.UDPAddr) {
		q := new(dns.Msg)
		q.Id = 77
		q.Question = []dns.Question{{Name: qname, Qtype: qtype, Qclass: qclass}}
		return r.reply(q, name, &net.UDPAddr{IP: net.IPv4(192, 168, 1, 10), Port: port})
	}

	m, to := ask("FLTR.local.", dns.TypeA, dns.ClassINET, 5353)
	if m == nil || to != group || len(m.Answer) != 1 || m.Id != 0 {
		t.Fatalf("multicast reply = %v to %v", m, to)
	}
	a := m.Answer[0].(*dns.A)
	if a.A.String() != "192.168.1.2" || a.Hdr.Class != dns.ClassINET|cacheFlush || a.Hdr.Ttl != ttl {
		t.Errorf("answer = %v", a)
	}

	if _, to := ask(name, dns.TypeA, dns.ClassINET|cacheFlush, 5353); to == group || to.Port != 5353 {
		t.Errorf("QU reply went to %v, want the asker", to)
	}

	m, to = ask(name, dns.TypeA, dns.ClassINET, 40000) // one-shot resolver
	if m == nil || to.Port != 40000 || m.Id != 77 || len(m.Question) != 1 {
		t.Fatalf("legacy reply = %v to %v", m, to)
	}
	if a := m.Answer[0].(*dns.A); a.Hdr.Class != dns.ClassINET || a.Hdr.Ttl != legacyTTL {
		t.Errorf("legacy answer = %v", a)
	}

	for _, q := range []struct {
		name  string
		qtype uint16
	}{{"other.local.", dns.TypeA}, {name, dns.TypeAAAA}} {
		if m, _ := ask(q.name, q.qtype, dns.ClassINET, 5353); m != nil {
			t.Errorf("answered %s %d: %v", q.name, q.qtype, m)
		}
	}
	if m, _ := ask(name, dns.TypeANY, dns.ClassINET, 5353); m == nil {
		t.Error("no answer to ANY")
	}

	addr = netip.Addr{}
	if m, _ := ask(name, dns.TypeA, dns.ClassINET, 5353); m != nil {
		t.Errorf("answered without an address: %v", m)
	}
}
