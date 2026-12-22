// Package dnssteer brings devices' IPv6 DNS lookups to this host when the
// router hands out its own address on the home network as the DNS server,
// as most home routers do.
//
// IPv6 steering (package ra) brings devices' traffic for the internet here,
// but the router's own address is on the same link, so devices send their
// lookups straight to it, past this host's DNS filtering. So, for the
// router's DNS server addresses that are on the link, and only those, this
// host tells devices that the address is at its own MAC address, with
// unsolicited neighbor advertisements and by answering devices' neighbor
// solicitations for it a moment after the router does, so its answer is the
// one they keep. It answers at once too, but the router is usually
// quicker, so the one lookup a device queued while asking would still go
// to the router. To spare devices from asking at all, this host also seeds
// their caches with the addresses ahead of time (see seed.go), every
// refresh; only a device that forgot an address and looks it up before the
// next refresh still asks. The lookups then reach this host, whose DNS redirect sends
// them to its resolver. When it stops, it advertises the router's real MAC
// address again.
//
// The same goes for the router's own link-local address when the router
// advertises itself with high preference, as IPv6 steering (package ra)
// does: devices then have two routers of equal preference and may pick the
// router, around this host. Taking over the router's address too makes
// either choice reach this host. Each of the router's advertisements
// carries its real MAC address, which devices take, so this host answers
// each one with its own advertisement at once.
//
// It never answers a duplicate address check (a solicitation from the
// unspecified address): answering one would make the router give up its own
// address when it next checks it, such as after a reboot. And it doesn't
// answer the router.
package dnssteer

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/netinfo"
	"github.com/mdlayher/packet"
	"golang.org/x/net/bpf"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

const (
	etherTypeIPv6 = 0x86dd

	typeRS = 133
	typeRA = 134
	typeNS = 135
	typeNA = 136

	optSLLA   = 1
	optTLLA   = 2
	optPrefix = 3
	optRDNSS  = 25

	// Neighbor advertisement flags.
	flagRouter    = 0x80
	flagSolicited = 0x40
	flagOverride  = 0x20

	// DefaultRefresh is how often the unsolicited advertisements are sent,
	// so devices that looked the address up from the router again go back
	// to this host soon.
	DefaultRefresh = 5 * time.Second
	// replyDelay is how long the second answer to a solicitation waits, so
	// it arrives after the router's and overrides it. The first goes out at
	// once: a device sends what it queued to whichever answer comes first.
	replyDelay = 30 * time.Millisecond
	// restoreCount is how many advertisements of the router's real MAC
	// address are sent when stopping.
	restoreCount = 3
)

// icmpv6Only passes Ethernet frames whose IPv6 header is followed directly
// by ICMPv6 (next header 58).
var icmpv6Only = func() []bpf.RawInstruction {
	raw, err := bpf.Assemble([]bpf.Instruction{
		bpf.LoadAbsolute{Off: 14 + 6, Size: 1},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 58, SkipFalse: 1},
		bpf.RetConstant{Val: 0xffff},
		bpf.RetConstant{Val: 0},
	})
	if err != nil {
		panic(err)
	}
	return raw
}()

// state is what the router's advertisements said, and decides what to
// answer. It does no I/O, so tests can drive it with frames.
type state struct {
	self   net.HardwareAddr // this host's MAC address
	router net.HardwareAddr // the router's, from its advertisements
	dns    map[netip.Addr]time.Time
	onLink map[netip.Prefix]time.Time
	// rivals are the router's link-local addresses it advertises from with
	// high preference, as a rival to this host, until they expire.
	rivals map[netip.Addr]time.Time
	// devices are the devices seen on the link, by MAC address (see seed.go).
	devices map[string]device
}

func newState(self net.HardwareAddr) *state {
	return &state{self: self, dns: map[netip.Addr]time.Time{}, onLink: map[netip.Prefix]time.Time{},
		rivals: map[netip.Addr]time.Time{}}
}

// rivalHold is the least time a rival router address is taken over after
// an advertisement, whatever lifetime it gave.
const rivalHold = 10 * time.Minute

// Bounds on what advertisements can make this host remember, and so steer
// and send for: anyone on the link can send them. A home router hands out
// one or two DNS servers and prefixes, and there's rarely a rival at all.
const (
	maxDNS     = 8
	maxOnLink  = 16
	maxRivals  = 8
	maxLearned = 24 * time.Hour // the longest any is remembered for
)

// remember puts k in m until exp (at most maxLearned from now), making room
// if m holds max already by dropping the entry that ends soonest.
func remember[K comparable](m map[K]time.Time, k K, now, exp time.Time, max int) {
	if _, ok := m[k]; !ok && len(m) >= max {
		var soonest K
		var at time.Time
		first := true
		for key, until := range m {
			if first || until.Before(at) {
				soonest, at, first = key, until, false
			}
		}
		delete(m, soonest)
	}
	if limit := now.Add(maxLearned); exp.After(limit) {
		exp = limit
	}
	m[k] = exp
}

// reply is an answer to a neighbor solicitation: a solicited advertisement
// of target at this host's MAC address, to dst.
type reply struct {
	dst, target netip.Addr
}

// handle takes in one Ethernet frame seen at now: a router advertisement
// updates what the router said, and a device's neighbor solicitation for
// one of the router's addresses taken over gets a reply. rival reports a
// rival advertisement (see rivals), which devices take the router's real
// MAC address from: this host should answer it at once.
func (s *state) handle(frame []byte, now time.Time) (r *reply, rival bool) {
	if len(frame) < 14+40+8 || binary.BigEndian.Uint16(frame[12:14]) != etherTypeIPv6 {
		return nil, false
	}
	srcMAC := net.HardwareAddr(frame[6:12])
	if slices.Equal(srcMAC, s.self) {
		return nil, false // our own
	}
	ip6 := frame[14:]
	if ip6[6] != 58 || ip6[7] != 255 { // ICMPv6 from the link itself
		return nil, false
	}
	src := netip.AddrFrom16([16]byte(ip6[8:24]))
	msg := ip6[40:]
	if n := int(binary.BigEndian.Uint16(ip6[4:6])); n < len(msg) {
		msg = msg[:n]
	}
	if len(msg) < 8 {
		return nil, false
	}
	if msg[0] != typeRA { // routers advertise; devices don't
		s.sawDevice(srcMAC, src, now)
	}
	switch msg[0] {
	case typeRA:
		return nil, s.advert(srcMAC, src, msg, now)
	case typeNS:
		if len(msg) < 24 || src.IsUnspecified() || slices.Equal(srcMAC, s.router) {
			return nil, false // a duplicate address check, or the router
		}
		target := netip.AddrFrom16([16]byte(msg[8:24]))
		if s.steered(target, now) {
			return &reply{dst: src, target: target}, false
		}
	}
	return nil, false
}

// advert takes in a router advertisement from mac and src, and reports
// whether it's a rival one (high preference, from a link-local address).
func (s *state) advert(mac net.HardwareAddr, src netip.Addr, msg []byte, now time.Time) (rival bool) {
	if len(msg) < 16 {
		return false
	}
	s.router = slices.Clone(mac)
	prf := (msg[5] >> 3) & 0b11
	lifetime := time.Duration(binary.BigEndian.Uint16(msg[6:8])) * time.Second
	if prf == 0b01 && lifetime > 0 && src.IsLinkLocalUnicast() {
		remember(s.rivals, src, now, now.Add(max(lifetime, rivalHold)), maxRivals)
		rival = true
	} else {
		delete(s.rivals, src)
	}
	opts := msg[16:]
	for len(opts) >= 8 {
		n := int(opts[1]) * 8
		if n == 0 || n > len(opts) {
			break
		}
		switch {
		case opts[0] == optPrefix && n >= 32 && opts[3]&0x80 != 0: // on-link
			p, err := netip.AddrFrom16([16]byte(opts[16:32])).Prefix(int(opts[2]))
			if err == nil {
				life := time.Duration(binary.BigEndian.Uint32(opts[4:8])) * time.Second
				if life > 0 {
					remember(s.onLink, p, now, now.Add(life), maxOnLink)
				} else {
					delete(s.onLink, p)
				}
			}
		case opts[0] == optRDNSS && n >= 24:
			life := time.Duration(binary.BigEndian.Uint32(opts[4:8])) * time.Second
			for a := opts[8:n]; len(a) >= 16; a = a[16:] {
				addr := netip.AddrFrom16([16]byte(a[:16]))
				if life > 0 {
					remember(s.dns, addr, now, now.Add(life), maxDNS)
				} else {
					delete(s.dns, addr)
				}
			}
		}
		opts = opts[n:]
	}
	return rival
}

// steered reports whether this host takes addr over: a rival router
// address, or a DNS server the router handed out that is on the link.
func (s *state) steered(addr netip.Addr, now time.Time) bool {
	if exp, ok := s.rivals[addr]; ok && now.Before(exp) {
		return true
	}
	if exp, ok := s.dns[addr]; !ok || !now.Before(exp) {
		return false
	}
	if addr.IsLinkLocalUnicast() {
		return true
	}
	for p, exp := range s.onLink {
		if now.Before(exp) && p.Contains(addr) {
			return true
		}
	}
	return false
}

// targets returns the addresses steered at now.
func (s *state) targets(now time.Time) []netip.Addr {
	var out []netip.Addr
	for a := range s.dns {
		if s.steered(a, now) {
			out = append(out, a)
		}
	}
	for a, exp := range s.rivals {
		if now.Before(exp) && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// advertisement returns a neighbor advertisement of target at mac.
func advertisement(target netip.Addr, mac net.HardwareAddr, solicited bool) []byte {
	b := make([]byte, 24, 32)
	b[0] = typeNA
	// The router flag: these addresses are the router's, and a device
	// that sees it cleared drops the router from its default routers.
	b[4] = flagRouter | flagOverride
	if solicited {
		b[4] |= flagSolicited
	}
	t := target.As16()
	copy(b[8:24], t[:])
	b = append(b, optTLLA, 1)
	return append(b, mac...)
}

// Config configures a Steerer.
type Config struct {
	Interface string
	Refresh   time.Duration // default DefaultRefresh
	Logf      func(format string, args ...any)
}

// Steerer takes over the router's on-link DNS addresses on one interface.
type Steerer struct {
	cfg  Config
	ifi  *net.Interface
	pkt  *packet.Conn
	icmp *ipv6.PacketConn
	conn net.PacketConn

	mu      sync.Mutex
	st      *state
	logged  map[netip.Addr]bool
	stopped bool // giving the addresses back: answer nothing more
}

// New opens the sockets for steering on cfg.Interface.
func New(cfg Config) (*Steerer, error) {
	if cfg.Refresh == 0 {
		cfg.Refresh = DefaultRefresh
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	ifi, err := net.InterfaceByName(cfg.Interface)
	if err != nil {
		return nil, err
	}
	pkt, err := packet.Listen(ifi, packet.Raw, etherTypeIPv6, nil)
	if err != nil {
		return nil, fmt.Errorf("dnssteer: %w", err)
	}
	fail := func(err error) (*Steerer, error) {
		pkt.Close()
		return nil, fmt.Errorf("dnssteer: %w", err)
	}
	if err := pkt.SetBPF(icmpv6Only); err != nil {
		return fail(err)
	}
	// Solicitations go to each address's solicited-node multicast group.
	rc, err := pkt.SyscallConn()
	if err != nil {
		return fail(err)
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = unix.SetsockoptPacketMreq(int(fd), unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP,
			&unix.PacketMreq{Ifindex: int32(ifi.Index), Type: unix.PACKET_MR_ALLMULTI})
	}); err != nil || serr != nil {
		return fail(errors.Join(err, serr))
	}
	conn, err := net.ListenPacket("ip6:ipv6-icmp", "::")
	if err != nil {
		return fail(err)
	}
	icmp := ipv6.NewPacketConn(conn)
	for _, err := range []error{
		icmp.SetMulticastHopLimit(255),
		icmp.SetHopLimit(255),
		icmp.SetMulticastInterface(ifi),
		icmp.SetMulticastLoopback(false),
	} {
		if err != nil {
			conn.Close()
			return fail(err)
		}
	}
	// This socket only sends: drop everything it would receive.
	var f ipv6.ICMPFilter
	f.SetAll(true)
	if err := icmp.SetICMPFilter(&f); err != nil {
		conn.Close()
		return fail(err)
	}
	return &Steerer{cfg: cfg, ifi: ifi, pkt: pkt, icmp: icmp, conn: conn,
		st: newState(ifi.HardwareAddr), logged: map[netip.Addr]bool{}}, nil
}

// send sends a neighbor advertisement to dst.
func (s *Steerer) send(msg []byte, dst netip.Addr) {
	ip := &net.IPAddr{IP: dst.AsSlice()}
	if dst.IsLinkLocalUnicast() || dst.IsLinkLocalMulticast() {
		ip.Zone = s.ifi.Name
	}
	cm := &ipv6.ControlMessage{IfIndex: s.ifi.Index, HopLimit: 255}
	if _, err := s.icmp.WriteTo(msg, cm, ip); err != nil {
		s.cfg.Logf("dnssteer: advertising to %s: %v", dst, err)
	}
}

var (
	allNodes   = netip.MustParseAddr("ff02::1")
	allRouters = netip.MustParseAddr("ff02::2")
)

// solicitation returns a router solicitation from mac.
func solicitation(mac net.HardwareAddr) []byte {
	b := make([]byte, 8, 16)
	b[0] = typeRS
	b = append(b, optSLLA, 1)
	return append(b, mac...)
}

// solicitEvery is how often, until the router's DNS addresses are known, a
// router solicitation asks the router to advertise them now rather than
// at its next periodic advertisement, which can be minutes away.
const solicitEvery = 30 * time.Second

// Run steers until stop is closed, then gives the addresses back to the
// router and returns.
func (s *Steerer) Run(stop <-chan struct{}) {
	go s.listen()
	s.send(solicitation(s.ifi.HardwareAddr), allRouters)
	t := time.NewTicker(s.cfg.Refresh)
	defer t.Stop()
	asked := time.Now()
	for {
		select {
		case <-stop:
			// Stop answering first, so no answer of ours lands after the
			// router's address went back out.
			s.mu.Lock()
			s.stopped = true
			s.mu.Unlock()
			s.restore()
			s.pkt.Close()
			s.conn.Close()
			return
		case <-t.C:
			s.mu.Lock()
			targets := s.st.targets(time.Now())
			for _, a := range targets {
				if !s.logged[a] {
					s.logged[a] = true
					what := "the router's DNS address"
					if _, ok := s.st.rivals[a]; ok {
						what = "the router's address (it advertises itself with high preference too)"
					}
					s.cfg.Logf("dnssteer: taking over %s %s", what, a)
				}
			}
			var devs []device
			if len(targets) > 0 {
				neighbors, _ := netinfo.Neighbors6(s.ifi.Name)
				devs = s.st.seedable(time.Now(), neighbors)
			}
			s.mu.Unlock()
			for _, a := range targets {
				s.send(advertisement(a, s.ifi.HardwareAddr, false), allNodes)
			}
			s.seed(devs, targets)
			if len(targets) == 0 && time.Since(asked) >= solicitEvery {
				s.send(solicitation(s.ifi.HardwareAddr), allRouters)
				asked = time.Now()
			}
		}
	}
}

// restore advertises the router's real MAC address for the addresses.
func (s *Steerer) restore() {
	s.mu.Lock()
	router := s.st.router
	targets := s.st.targets(time.Now())
	s.mu.Unlock()
	if router == nil || len(targets) == 0 {
		return
	}
	for i := 0; i < restoreCount; i++ {
		for _, a := range targets {
			s.send(advertisement(a, router, false), allNodes)
		}
		if i < restoreCount-1 {
			time.Sleep(200 * time.Millisecond)
		}
	}
	s.cfg.Logf("dnssteer: gave %d DNS address(es) back to the router", len(targets))
}

// listen reads frames until the socket is closed.
func (s *Steerer) listen() {
	buf := make([]byte, 1514)
	for {
		n, _, err := s.pkt.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		s.mu.Lock()
		r, rival := s.st.handle(buf[:n], time.Now())
		if s.stopped {
			r, rival = nil, false
		}
		var rivals []netip.Addr
		if rival {
			now := time.Now()
			for a, exp := range s.st.rivals {
				if now.Before(exp) {
					rivals = append(rivals, a)
				}
			}
		}
		s.mu.Unlock()
		if len(rivals) > 0 {
			// Devices just took the router's real MAC address from this
			// advertisement: give them ours again, after the router's.
			time.AfterFunc(replyDelay, func() {
				s.mu.Lock()
				stopped := s.stopped
				s.mu.Unlock()
				if stopped {
					return
				}
				for _, a := range rivals {
					s.send(advertisement(a, s.ifi.HardwareAddr, false), allNodes)
				}
			})
		}
		if r != nil {
			msg := advertisement(r.target, s.ifi.HardwareAddr, true)
			dst := r.dst
			s.send(msg, dst)
			time.AfterFunc(replyDelay, func() {
				s.mu.Lock()
				stopped := s.stopped
				s.mu.Unlock()
				if !stopped {
					s.send(msg, dst)
				}
			})
		}
	}
}
