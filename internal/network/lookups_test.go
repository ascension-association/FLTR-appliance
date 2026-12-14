package network

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/miekg/dns"

	"github.com/ascension-association/FLTR-appliance/internal/filter"
)

func TestLookupReporter(t *testing.T) {
	var got []NetEvent
	r := newLookupReporter(func(e NetEvent) { got = append(got, e) })
	phone := netip.MustParseAddr("192.168.1.20")
	a := func(s string) []netip.Addr { return []netip.Addr{netip.MustParseAddr(s)} }
	r.record(filter.Lookup{Client: phone, Name: "www.example.com", Type: dns.TypeA, Addrs: a("93.184.216.34")})
	r.record(filter.Lookup{Client: phone, Name: "www.example.com", Type: dns.TypeAAAA, Addrs: a("2606:2800:220:1::")})
	r.record(filter.Lookup{Client: phone, Name: "www.example.com", Type: dns.TypeA})
	r.record(filter.Lookup{Client: phone, Name: "ipv6only.example", Type: dns.TypeAAAA, Addrs: a("2001:db8::1")})
	// The appliance's own lookups (fltr health) aren't a device's.
	r.record(filter.Lookup{Client: netip.MustParseAddr("127.0.0.1"), Name: "fltr.home", Type: dns.TypeA})
	r.flush()
	if len(got) != 1 {
		t.Fatalf("events = %+v, want one for the phone", got)
	}
	e := got[0]
	if e.Kind != EventLookups || e.Client != "192.168.1.20" || e.Lookups["www.example.com"] != 2 || len(e.Lookups) != 1 {
		t.Errorf("event = %+v (want 2 lookups of www.example.com; AAAA alone isn't counted)", e)
	}
	if len(e.Addrs["www.example.com"]) != 2 || len(e.Addrs["ipv6only.example"]) != 1 {
		t.Errorf("addrs = %v, want both of www.example.com's and ipv6only.example's", e.Addrs)
	}
	got = nil
	r.flush()
	if len(got) != 0 {
		t.Errorf("a second flush reported %+v again", got)
	}

	// Many names are split over events, and capped.
	for i := range maxLookupNames + 50 {
		r.record(filter.Lookup{Client: phone, Name: fmt.Sprintf("n%d.example", i), Type: dns.TypeA})
	}
	r.flush()
	total := 0
	for _, e := range got {
		if len(e.Lookups) > namesPerEvent {
			t.Errorf("an event has %d names, over %d", len(e.Lookups), namesPerEvent)
		}
		total += len(e.Lookups)
	}
	if total != maxLookupNames {
		t.Errorf("%d names reported, want the cap %d", total, maxLookupNames)
	}
}
