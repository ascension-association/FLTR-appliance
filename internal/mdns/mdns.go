// Package mdns answers multicast DNS (RFC 6762) queries for one name, so
// devices on the home network can open FLTR's page at http://fltr.local
// without knowing the appliance's address. Phones, tablets and computers resolve
// .local names this way on their own. (http://my.fltr.us, the name FLTR tells
// people to use, is answered by network protection's resolver instead.)
package mdns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

var group = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}

const (
	ttl        = 120 // seconds, as RFC 6762 recommends for host records
	legacyTTL  = 10  // for one-shot queries from ports other than 5353
	cacheFlush = 0x8000
)

// Responder answers A queries for Name with Addr's address.
type Responder struct {
	Name string            // e.g. "fltr.local"
	Addr func() netip.Addr // this host's IPv4 address on the home network; invalid to stay quiet
	// Interface names the interface to answer on (the home network's), or
	// "" while there's none yet; the responder rejoins when it changes.
	Interface func() string
	Logf      func(format string, args ...any)
}

// recheck is how often Run checks Interface.
var recheck = 15 * time.Second

// Run answers queries until ctx ends, on Interface's interface.
func (r *Responder) Run(ctx context.Context) error {
	for ctx.Err() == nil {
		name := r.Interface()
		ifi, err := net.InterfaceByName(name)
		if name == "" || err != nil {
			if !sleep(ctx, recheck) {
				return nil
			}
			continue
		}
		if err := r.serve(ctx, ifi, func() bool { return r.Interface() != name }); err != nil {
			return err
		}
	}
	return nil
}

// serve answers on ifi until ctx ends or moved reports the interface
// changed. It announces the name at the start, as RFC 6762 asks, so caches
// that saw an older address update.
func (r *Responder) serve(ctx context.Context, ifi *net.Interface, moved func() bool) error {
	conn, err := net.ListenMulticastUDP("udp4", ifi, group)
	if err != nil {
		return err
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		t := time.NewTicker(recheck)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
			case <-done:
			case <-t.C:
				if !moved() {
					continue
				}
			}
			conn.Close()
			return
		}
	}()
	name := dns.Fqdn(strings.ToLower(r.Name))
	for i := 0; i < 2; i++ {
		if a := r.answer(name, ttl); a != nil {
			m := new(dns.Msg)
			m.Response, m.Authoritative = true, true
			m.Answer = []dns.RR{a}
			r.send(conn, m, group)
		}
		if !sleep(ctx, time.Second) {
			return nil
		}
	}
	buf := make([]byte, 9000)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil // ctx ended, or the interface changed
			}
			return err
		}
		var q dns.Msg
		if q.Unpack(buf[:n]) != nil || q.Response {
			continue
		}
		if resp, to := r.reply(&q, name, src); resp != nil {
			r.send(conn, resp, to)
		}
	}
}

// reply returns the answer to q, if it asks for name, and where to send it:
// to the asker for a one-shot query (from a port other than 5353) or one
// asking for a unicast reply, otherwise to the group.
func (r *Responder) reply(q *dns.Msg, name string, src *net.UDPAddr) (*dns.Msg, *net.UDPAddr) {
	legacy := src.Port != group.Port
	for _, qq := range q.Question {
		if !strings.EqualFold(qq.Name, name) || (qq.Qtype != dns.TypeA && qq.Qtype != dns.TypeANY) {
			continue
		}
		t := uint32(ttl)
		if legacy {
			t = legacyTTL
		}
		a := r.answer(name, t)
		if a == nil {
			return nil, nil
		}
		m := new(dns.Msg)
		m.Response, m.Authoritative = true, true
		m.Answer = []dns.RR{a}
		switch {
		case legacy:
			// One-shot resolvers expect a normal DNS reply: same ID and
			// question, and no cache-flush bit.
			m.Id, m.Question = q.Id, []dns.Question{qq}
			a.Header().Class = dns.ClassINET
			return m, src
		case qq.Qclass&cacheFlush != 0: // QU: unicast reply requested
			return m, src
		default:
			return m, group
		}
	}
	return nil, nil
}

func (r *Responder) answer(name string, t uint32) *dns.A {
	addr := r.Addr()
	if !addr.Is4() {
		return nil
	}
	return &dns.A{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET | cacheFlush, Ttl: t},
		A:   net.IP(addr.AsSlice()),
	}
}

func (r *Responder) send(conn *net.UDPConn, m *dns.Msg, to *net.UDPAddr) {
	b, err := m.Pack()
	if err != nil {
		return
	}
	if _, err := conn.WriteToUDP(b, to); err != nil && r.Logf != nil {
		r.Logf("mdns: %v", err)
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
