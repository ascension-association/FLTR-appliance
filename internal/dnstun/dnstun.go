// Package dnstun answers DNS queries that arrive as IP packets on a TUN
// device, as the Android app's DNS-only VPN delivers them: the VPN routes
// only the resolver's own addresses and those the app blocks, so every
// packet is a query to answer or something to refuse. It speaks UDP over
// IPv4 and IPv6; DNS over TCP isn't carried, so an answer too big for one
// packet is trimmed and marked truncated. TCP connections are refused with a
// reset, so an app gives up at once instead of waiting; the rest is dropped,
// unless Server.Other takes it.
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
	// Other, if set, is offered each packet that isn't a query, and says
	// whether it took it; the packet is only its own until it returns.
	Other func(packet []byte) bool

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
			if s.Other != nil && s.Other(buf[:n]) {
				continue
			}
			if rst := refuse(buf[:n]); rst != nil {
				s.wmu.Lock()
				tun.Write(rst)
				s.wmu.Unlock()
			}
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
	protoTCP = 6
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

// TCP flags.
const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10
)

// refuse is the reset that answers the TCP segment in IP packet p (RFC 9293,
// 3.5.2), or nil if p isn't one or is a reset itself.
func refuse(p []byte) []byte {
	if len(p) < 1 {
		return nil
	}
	var src, dst netip.Addr
	var seg []byte
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return nil
		}
		ihl := int(p[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(p[2:4]))
		if ihl < 20 || total > len(p) || total < ihl+20 || p[9] != protoTCP || binary.BigEndian.Uint16(p[6:8])&0x3fff != 0 {
			return nil
		}
		src, dst, seg = netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20])), p[ihl:total]
	case 6:
		if len(p) < 40 {
			return nil
		}
		plen := int(binary.BigEndian.Uint16(p[4:6]))
		if p[6] != protoTCP || 40+plen > len(p) || plen < 20 {
			return nil
		}
		src, dst, seg = netip.AddrFrom16([16]byte(p[8:24])), netip.AddrFrom16([16]byte(p[24:40])), p[40:40+plen]
	default:
		return nil
	}
	flags, off := seg[13], int(seg[12]>>4)*4
	if flags&tcpRST != 0 || off < 20 || off > len(seg) {
		return nil
	}
	rst := make([]byte, 20)
	copy(rst[0:2], seg[2:4])
	copy(rst[2:4], seg[0:2])
	rst[12] = 5 << 4
	if flags&tcpACK != 0 {
		copy(rst[4:8], seg[8:12])
		rst[13] = tcpRST
	} else {
		n := uint32(len(seg) - off)
		if flags&tcpSYN != 0 {
			n++
		}
		if flags&tcpFIN != 0 {
			n++
		}
		binary.BigEndian.PutUint32(rst[8:12], binary.BigEndian.Uint32(seg[4:8])+n)
		rst[13] = tcpRST | tcpACK
	}
	binary.BigEndian.PutUint16(rst[16:18], checksum(protoTCP, dst, src, rst))
	return packet(protoTCP, dst, src, rst)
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
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], q.dstPort)
	binary.BigEndian.PutUint16(udp[2:4], q.srcPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	c := checksum(protoUDP, q.dst, q.src, udp)
	if c == 0 {
		c = 0xffff // zero means "no checksum"
	}
	binary.BigEndian.PutUint16(udp[6:8], c)
	return packet(protoUDP, q.dst, q.src, udp)
}

// packet puts seg, of protocol proto, in an IP packet from src to dst.
func packet(proto byte, src, dst netip.Addr, seg []byte) []byte {
	if src.Is4() {
		p := make([]byte, 20, 20+len(seg))
		p[0] = 0x45
		binary.BigEndian.PutUint16(p[2:4], uint16(20+len(seg)))
		p[8] = 64 // TTL
		p[9] = proto
		copy(p[12:16], src.AsSlice())
		copy(p[16:20], dst.AsSlice())
		binary.BigEndian.PutUint16(p[10:12], ^fold(sum(0, p)))
		return append(p, seg...)
	}
	p := make([]byte, 40, 40+len(seg))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:6], uint16(len(seg)))
	p[6] = proto
	p[7] = 64 // hop limit
	copy(p[8:24], src.AsSlice())
	copy(p[24:40], dst.AsSlice())
	return append(p, seg...)
}

// checksum is the UDP or TCP checksum over the pseudo-header and seg (whose
// checksum field is zero).
func checksum(proto byte, src, dst netip.Addr, seg []byte) uint16 {
	acc := sum(0, src.AsSlice())
	acc = sum(acc, dst.AsSlice())
	n := len(seg)
	acc = sum(acc, []byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n), 0, 0, 0, proto})
	return ^fold(sum(acc, seg))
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
