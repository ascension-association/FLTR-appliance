// Package dnstun answers DNS queries that arrive as IP packets on a TUN
// device, as the Android app's DNS-only VPN delivers them: the VPN routes
// only the resolver's own addresses, so every packet is a query to it (or
// something to drop). It speaks UDP over IPv4 and IPv6; DNS over TCP isn't
// carried, so an answer too big for one packet is trimmed and marked
// truncated.
package dnstun

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"

	"github.com/miekg/dns"
)

// Server answers the queries on one TUN device.
type Server struct {
	// Resolver holds the addresses queries are sent to (the VPN's DNS
	// servers); packets to any other address are dropped.
	Resolver []netip.Addr
	// MTU is the TUN device's MTU (default 1500): answers are trimmed to
	// fit in one packet.
	MTU int
	// Handler answers each query.
	Handler dns.Handler

	wmu sync.Mutex
}

// Serve reads packets from tun and answers each query on its own
// goroutine, until reading fails or ctx is done (then it closes tun, if it
// can, to end the read).
func (s *Server) Serve(ctx context.Context, tun io.ReadWriter) error {
	if c, ok := tun.(io.Closer); ok {
		stop := context.AfterFunc(ctx, func() { c.Close() })
		defer stop()
	}
	buf := make([]byte, 65535)
	for {
		n, err := tun.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		q, ok := s.parse(buf[:n])
		if !ok {
			continue
		}
		go s.answer(tun, q)
	}
}

// query is one DNS query taken from a packet.
type query struct {
	src, dst         netip.Addr
	srcPort, dstPort uint16
	payload          []byte
}

const (
	protoUDP = 17
	dnsPort  = 53
)

// parse takes a DNS query to the resolver out of an IP packet.
func (s *Server) parse(p []byte) (query, bool) {
	if len(p) < 1 {
		return query{}, false
	}
	var q query
	var udp []byte
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return query{}, false
		}
		ihl := int(p[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(p[2:4]))
		// Fragments (more-fragments flag or an offset) aren't reassembled.
		if ihl < 20 || total > len(p) || total < ihl+8 || p[9] != protoUDP || binary.BigEndian.Uint16(p[6:8])&0x3fff != 0 {
			return query{}, false
		}
		q.src = netip.AddrFrom4([4]byte(p[12:16]))
		q.dst = netip.AddrFrom4([4]byte(p[16:20]))
		udp = p[ihl:total]
	case 6:
		if len(p) < 40 {
			return query{}, false
		}
		plen := int(binary.BigEndian.Uint16(p[4:6]))
		// Extension headers before UDP aren't followed: queries don't use them.
		if p[6] != protoUDP || 40+plen > len(p) || plen < 8 {
			return query{}, false
		}
		q.src = netip.AddrFrom16([16]byte(p[8:24]))
		q.dst = netip.AddrFrom16([16]byte(p[24:40]))
		udp = p[40 : 40+plen]
	default:
		return query{}, false
	}
	ulen := int(binary.BigEndian.Uint16(udp[4:6]))
	if ulen < 8 || ulen > len(udp) {
		return query{}, false
	}
	q.srcPort = binary.BigEndian.Uint16(udp[0:2])
	q.dstPort = binary.BigEndian.Uint16(udp[2:4])
	if q.dstPort != dnsPort || !s.isResolver(q.dst) {
		return query{}, false
	}
	q.payload = append([]byte(nil), udp[8:ulen]...)
	return q, true
}

func (s *Server) isResolver(a netip.Addr) bool {
	for _, r := range s.Resolver {
		if r == a {
			return true
		}
	}
	return false
}

// answer runs the handler on q and writes its answer back to tun.
func (s *Server) answer(tun io.Writer, q query) {
	req := new(dns.Msg)
	if err := req.Unpack(q.payload); err != nil || len(req.Question) == 0 {
		return
	}
	w := &writer{q: q, req: req, max: s.maxPayload(q, req)}
	s.Handler.ServeDNS(w, req)
	if w.out == nil {
		return
	}
	pkt := reply(q, w.out)
	s.wmu.Lock()
	defer s.wmu.Unlock()
	tun.Write(pkt)
}

// maxPayload is the largest DNS answer that fits: what the query allows
// (512 bytes, or its EDNS buffer size) and what one packet carries.
func (s *Server) maxPayload(q query, req *dns.Msg) int {
	mtu := s.MTU
	if mtu <= 0 {
		mtu = 1500
	}
	room := mtu - 20 - 8
	if q.src.Is6() {
		room = mtu - 40 - 8
	}
	size := dns.MinMsgSize
	if opt := req.IsEdns0(); opt != nil && int(opt.UDPSize()) > size {
		size = int(opt.UDPSize())
	}
	return min(size, room)
}

// writer is the dns.ResponseWriter for one query: it keeps the answer,
// trimmed to fit.
type writer struct {
	q   query
	req *dns.Msg
	max int
	out []byte
}

func (w *writer) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: w.q.dst.AsSlice(), Port: int(w.q.dstPort)}
}

func (w *writer) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: w.q.src.AsSlice(), Port: int(w.q.srcPort)}
}

func (w *writer) WriteMsg(m *dns.Msg) error {
	m.Truncate(w.max)
	b, err := m.Pack()
	if err != nil {
		return err
	}
	w.out = b
	return nil
}

func (w *writer) Write(b []byte) (int, error) {
	if len(b) > w.max {
		return 0, errors.New("dnstun: answer too big")
	}
	w.out = append([]byte(nil), b...)
	return len(b), nil
}

func (w *writer) Close() error        { return nil }
func (w *writer) TsigStatus() error   { return nil }
func (w *writer) TsigTimersOnly(bool) {}
func (w *writer) Hijack()             {}

// reply builds the IP packet carrying payload back from the resolver to
// the asker.
func reply(q query, payload []byte) []byte {
	ulen := 8 + len(payload)
	var p []byte
	var udp []byte
	if q.src.Is4() {
		p = make([]byte, 20+ulen)
		p[0] = 0x45
		binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
		p[8] = 64 // TTL
		p[9] = protoUDP
		d, s := q.dst.As4(), q.src.As4()
		copy(p[12:16], d[:])
		copy(p[16:20], s[:])
		binary.BigEndian.PutUint16(p[10:12], ^fold(sum(0, p[:20])))
		udp = p[20:]
	} else {
		p = make([]byte, 40+ulen)
		p[0] = 0x60
		binary.BigEndian.PutUint16(p[4:6], uint16(ulen))
		p[6] = protoUDP
		p[7] = 64 // hop limit
		d, s := q.dst.As16(), q.src.As16()
		copy(p[8:24], d[:])
		copy(p[24:40], s[:])
		udp = p[40:]
	}
	binary.BigEndian.PutUint16(udp[0:2], q.dstPort)
	binary.BigEndian.PutUint16(udp[2:4], q.srcPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(ulen))
	copy(udp[8:], payload)
	binary.BigEndian.PutUint16(udp[6:8], udpChecksum(q.dst, q.src, udp))
	return p
}

// udpChecksum is the UDP checksum over the pseudo-header and udp (whose
// checksum field is zero).
func udpChecksum(src, dst netip.Addr, udp []byte) uint16 {
	acc := sum(0, src.AsSlice())
	acc = sum(acc, dst.AsSlice())
	n := len(udp)
	if src.Is4() {
		acc = sum(acc, []byte{0, protoUDP, byte(n >> 8), byte(n)})
	} else {
		acc = sum(acc, []byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n), 0, 0, 0, protoUDP})
	}
	c := ^fold(sum(acc, udp))
	if c == 0 {
		c = 0xffff // zero means "no checksum"
	}
	return c
}

// sum adds b to the ones' complement sum acc, 16 bits at a time.
func sum(acc uint32, b []byte) uint32 {
	for len(b) >= 2 {
		acc += uint32(b[0])<<8 | uint32(b[1])
		b = b[2:]
	}
	if len(b) == 1 {
		acc += uint32(b[0]) << 8
	}
	return acc
}

func fold(acc uint32) uint16 {
	for acc>>16 != 0 {
		acc = acc&0xffff + acc>>16
	}
	return uint16(acc)
}
