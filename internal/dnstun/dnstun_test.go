package dnstun

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// fakeTUN hands out the packets in in, and records what's written.
type fakeTUN struct {
	in  chan []byte
	out chan []byte
}

func (t *fakeTUN) Read(b []byte) (int, error) {
	p, ok := <-t.in
	if !ok {
		return 0, io.EOF
	}
	return copy(b, p), nil
}

func (t *fakeTUN) Write(b []byte) (int, error) {
	t.out <- append([]byte(nil), b...)
	return len(b), nil
}

// queryPacket is a packet from client to the resolver asking for name.
func queryPacket(t *testing.T, client, resolver netip.Addr, name string, edns uint16) []byte {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	if edns > 0 {
		m.SetEdns0(edns, false)
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	// reply builds a packet from q.dst to q.src: the query, as the client sends it.
	return reply(query{src: resolver, dst: client, srcPort: 53, dstPort: 40000}, b)
}

// check verifies a reply's checksums and returns its source, destination and DNS message.
func check(t *testing.T, p []byte) (src, dst netip.Addr, m *dns.Msg) {
	t.Helper()
	var udp []byte
	if p[0]>>4 == 4 {
		if fold(sum(0, p[:20])) != 0xffff {
			t.Fatal("bad IPv4 header checksum")
		}
		src, dst, udp = netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20])), p[20:]
	} else {
		src, dst, udp = netip.AddrFrom16([16]byte(p[8:24])), netip.AddrFrom16([16]byte(p[24:40])), p[40:]
	}
	saved := binary.BigEndian.Uint16(udp[6:8])
	binary.BigEndian.PutUint16(udp[6:8], 0)
	if got := checksum(protoUDP, src, dst, udp); got != saved {
		t.Fatalf("UDP checksum %04x, want %04x", saved, got)
	}
	if binary.BigEndian.Uint16(udp[0:2]) != 53 || binary.BigEndian.Uint16(udp[2:4]) != 40000 {
		t.Fatalf("ports %d -> %d", binary.BigEndian.Uint16(udp[0:2]), binary.BigEndian.Uint16(udp[2:4]))
	}
	m = new(dns.Msg)
	if err := m.Unpack(udp[8:]); err != nil {
		t.Fatal(err)
	}
	return src, dst, m
}

func TestServe(t *testing.T) {
	v4, v6 := netip.MustParseAddr("10.111.222.1"), netip.MustParseAddr("fd00:f17e::1")
	client4, client6 := netip.MustParseAddr("10.111.222.2"), netip.MustParseAddr("fd00:f17e::2")
	var asked []netip.Addr
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		ap, _ := netip.ParseAddrPort(w.RemoteAddr().String())
		asked = append(asked, ap.Addr())
		m := new(dns.Msg)
		m.SetReply(r)
		n := 1
		if r.Question[0].Name == "big.example." {
			n = 100 // far more than 512 bytes
		}
		for i := range n {
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, byte(i))})
		}
		w.WriteMsg(m)
	})
	tun := &fakeTUN{in: make(chan []byte, 8), out: make(chan []byte, 8)}
	s := &Server{Resolver: []netip.Addr{v4, v6}, Handler: h}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Serve(ctx, tun)

	next := func() []byte {
		t.Helper()
		select {
		case p := <-tun.out:
			return p
		case <-time.After(5 * time.Second):
			t.Fatal("no answer")
			return nil
		}
	}

	tun.in <- queryPacket(t, client4, v4, "example.com", 0)
	src, dst, m := check(t, next())
	if src != v4 || dst != client4 || len(m.Answer) != 1 || m.Truncated {
		t.Fatalf("IPv4 answer from %v to %v: %v", src, dst, m)
	}

	tun.in <- queryPacket(t, client6, v6, "example.com", 0)
	if src, dst, m = check(t, next()); src != v6 || dst != client6 || len(m.Answer) != 1 {
		t.Fatalf("IPv6 answer from %v to %v: %v", src, dst, m)
	}

	// Too big for 512 bytes: trimmed and marked truncated; with EDNS, more fits.
	tun.in <- queryPacket(t, client4, v4, "big.example", 0)
	p := next()
	if _, _, m = check(t, p); !m.Truncated || len(p) > 20+8+512 {
		t.Fatalf("big answer: %d bytes, truncated %v", len(p), m.Truncated)
	}
	tun.in <- queryPacket(t, client4, v4, "big.example", 4096)
	p = next()
	if _, _, m = check(t, p); len(p) > 1500 || len(m.Answer) <= 20 {
		t.Fatalf("big answer with EDNS: %d bytes, %d answers", len(p), len(m.Answer))
	}

	// A TCP connection is refused at once.
	for _, a := range [][2]netip.Addr{{client4, netip.MustParseAddr("82.145.209.253")}, {client6, netip.MustParseAddr("2001:4c28::1")}} {
		syn := make([]byte, 24) // with a 4-byte option
		binary.BigEndian.PutUint16(syn[0:2], 40000)
		binary.BigEndian.PutUint16(syn[2:4], 1080)
		binary.BigEndian.PutUint32(syn[4:8], 0xffffffff) // the acknowledgment wraps
		syn[12], syn[13] = 6<<4, tcpSYN
		tun.in <- packet(protoTCP, a[0], a[1], syn)
		p := next()
		seg := p[20:]
		if a[0].Is6() {
			seg = p[40:]
		}
		if string(p[:len(p)-len(seg)]) != string(packet(protoTCP, a[1], a[0], seg)[:len(p)-len(seg)]) {
			t.Errorf("reset's IP header: % x", p)
		}
		if checksum(protoTCP, a[1], a[0], seg) != 0 {
			t.Error("reset's checksum is wrong")
		}
		if binary.BigEndian.Uint16(seg[0:2]) != 1080 || binary.BigEndian.Uint16(seg[2:4]) != 40000 ||
			binary.BigEndian.Uint32(seg[8:12]) != 0 || seg[13] != tcpRST|tcpACK {
			t.Errorf("reset: % x", seg)
		}
		if refuse(p) != nil {
			t.Error("a reset was answered")
		}
		syn[13] = tcpACK
		binary.BigEndian.PutUint32(syn[8:12], 77)
		if seg = refuse(packet(protoTCP, client4, v4, syn))[20:]; binary.BigEndian.Uint32(seg[4:8]) != 77 || seg[13] != tcpRST {
			t.Errorf("reset of an open connection: % x", seg)
		}
	}

	// Not to the resolver, not port 53, or garbage: dropped.
	tun.in <- queryPacket(t, client4, netip.MustParseAddr("8.8.8.8"), "example.com", 0)
	bad := queryPacket(t, client4, v4, "example.com", 0)
	binary.BigEndian.PutUint16(bad[22:24], 5353)
	tun.in <- bad
	tun.in <- []byte{0x45, 0, 0}
	tun.in <- queryPacket(t, client4, v4, "example.com", 0)
	if src, _, _ = check(t, next()); src != v4 {
		t.Fatal("dropped packets were answered")
	}
	if len(asked) != 5 || asked[0] != client4 || asked[1] != client6 {
		t.Errorf("handler saw %v", asked)
	}
}
