package filter

import (
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// freeAddr finds a local port free for UDP and TCP.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// An answered lookup is reported with its addresses; a blocked one isn't.
func TestOnLookup(t *testing.T) {
	up := freeAddr(t)
	srv := &dns.Server{Addr: up, Net: "udp", Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("93.184.216.34"),
		})
		w.WriteMsg(m)
	})}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go srv.ListenAndServe()
	defer srv.Shutdown()
	<-started

	ss := NewSafeSearch(up)
	bl := NewBlocklist()
	bl.Add("blocked.test")
	ss.SetBlocklist(bl)
	var mu sync.Mutex
	var got []Lookup
	ss.SetOnLookup(func(l Lookup) { mu.Lock(); got = append(got, l); mu.Unlock() })
	addr := freeAddr(t)
	if _, err := ss.Start(addr); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"WWW.Example.com.", "www.blocked.test."} {
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		if _, _, err := (&dns.Client{Timeout: 2 * time.Second}).Exchange(m, addr); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(50 * time.Millisecond) // reported after the answer is sent
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("lookups = %+v, want only www.example.com", got)
	}
	l := got[0]
	if l.Name != "www.example.com" || l.Type != dns.TypeA || !l.Client.IsLoopback() ||
		len(l.Addrs) != 1 || l.Addrs[0] != netip.MustParseAddr("93.184.216.34") {
		t.Errorf("lookup = %+v", l)
	}
}
