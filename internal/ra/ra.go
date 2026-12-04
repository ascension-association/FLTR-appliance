// Package ra sends IPv6 router advertisements that make this host the
// devices' preferred IPv6 router on its link, for steering their IPv6
// traffic through it with one cable.
//
// The advertisements carry no prefixes, so devices keep the addresses,
// DNS servers and other settings from the real router. They only add this
// host as a default router with high preference (RFC 4191), which devices
// prefer over the router's usual medium preference. A router that also
// advertises high preference ties with this host, and devices may then use
// either; so may devices that ignore router preference.
//
// The lifetime is long enough for Android, which ignores router lifetimes
// under 180 seconds to save battery. When Run stops, it advertises a zero
// lifetime, so devices drop this host at once rather than when the
// lifetime runs out.
package ra

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/ipv6"
)

// Preference is a default router preference (RFC 4191). The zero value is
// high, what steering wants.
type Preference uint8

// Default router preferences.
const (
	PrefHigh Preference = iota
	PrefMedium
	PrefLow
)

// bits returns p as encoded in a router advertisement's flags.
func (p Preference) bits() byte {
	switch p {
	case PrefMedium:
		return 0b00
	case PrefLow:
		return 0b11
	default:
		return 0b01
	}
}

const (
	typeRouterAdvertisement = 134
	typeRouterSolicitation  = 133
	optSourceLinkLayer      = 1
	optPrefix               = 3
	optRDNSS                = 25

	// DefaultLifetime is how long devices keep this host as a router after
	// an advertisement. Android ignores lifetimes under 180 seconds.
	DefaultLifetime = 10 * time.Minute
	// DefaultInterval is how often advertisements are sent, on average.
	DefaultInterval = time.Minute
	// minGap is the shortest time between two advertisements (RFC 4861's
	// MIN_DELAY_BETWEEN_RAS), so solicitations can't make this host flood
	// the link.
	minGap = 3 * time.Second
	// finalCount is how many zero-lifetime advertisements are sent when
	// stopping (MAX_FINAL_RTR_ADVERTISEMENTS).
	finalCount = 3
)

var allNodes = &net.IPAddr{IP: net.ParseIP("ff02::1")}

// Message returns a router advertisement with preference pref, router
// lifetime lifetime (0 withdraws this host as a router), no prefixes, and
// mac as its source link-layer address option. Its checksum is left zero:
// the kernel fills it in for ICMPv6 sockets.
func Message(pref Preference, lifetime time.Duration, mac net.HardwareAddr) []byte {
	return message(pref, lifetime, mac, nil, nil)
}

// message is Message with on-link prefixes (no address autoconfiguration)
// and DNS servers, as a home router advertises them; the tests' router
// sends them.
func message(pref Preference, lifetime time.Duration, mac net.HardwareAddr, onLink []netip.Prefix, dns []netip.Addr) []byte {
	b := make([]byte, 16, 24)
	b[0] = typeRouterAdvertisement
	// b[4]: current hop limit, 0 (unspecified). b[5]: M and O flags off,
	// and the preference in bits 3-4.
	b[5] = pref.bits() << 3
	secs := lifetime / time.Second
	secs = max(0, min(secs, 9000)) // the most RFC 4861 allows
	binary.BigEndian.PutUint16(b[6:8], uint16(secs))
	// b[8:16]: reachable time and retransmission timer, 0 (unspecified).
	if len(mac) == 6 {
		b = append(b, optSourceLinkLayer, 1)
		b = append(b, mac...)
	}
	for _, p := range onLink {
		o := make([]byte, 32)
		o[0], o[1], o[2], o[3] = optPrefix, 4, byte(p.Bits()), 0x80 // on-link
		binary.BigEndian.PutUint32(o[4:8], 86400)                   // valid
		binary.BigEndian.PutUint32(o[8:12], 14400)                  // preferred
		a := p.Masked().Addr().As16()
		copy(o[16:32], a[:])
		b = append(b, o...)
	}
	if len(dns) > 0 {
		o := make([]byte, 8, 8+16*len(dns))
		o[0], o[1] = optRDNSS, byte(1+2*len(dns))
		binary.BigEndian.PutUint32(o[4:8], 1800)
		for _, d := range dns {
			a := d.As16()
			o = append(o, a[:]...)
		}
		b = append(b, o...)
	}
	return b
}

// Config configures an Advertiser.
type Config struct {
	Interface  string
	Preference Preference    // the zero value is PrefHigh
	Lifetime   time.Duration // default DefaultLifetime
	Interval   time.Duration // default DefaultInterval
	Logf       func(format string, args ...any)

	// OnLink and DNS are advertised as a home router does: on-link
	// prefixes and DNS servers. Steering sends neither, so devices keep the
	// router's; the tests' router sends both.
	OnLink []netip.Prefix
	DNS    []netip.Addr
}

// Advertiser sends router advertisements on one interface: periodically,
// and in answer to router solicitations.
type Advertiser struct {
	cfg  Config
	ifi  *net.Interface
	conn net.PacketConn
	pc   *ipv6.PacketConn

	mu       sync.Mutex
	last     time.Time
	failures int
}

// New opens an ICMPv6 socket for advertising on cfg.Interface.
func New(cfg Config) (*Advertiser, error) {
	if cfg.Lifetime == 0 {
		cfg.Lifetime = DefaultLifetime
	}
	if cfg.Interval == 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	ifi, err := net.InterfaceByName(cfg.Interface)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenPacket("ip6:ipv6-icmp", "::")
	if err != nil {
		return nil, fmt.Errorf("ra: %w", err)
	}
	pc := ipv6.NewPacketConn(conn)
	fail := func(err error) (*Advertiser, error) {
		conn.Close()
		return nil, fmt.Errorf("ra: %w", err)
	}
	// Neighbor discovery messages must have a hop limit of 255, which tells
	// receivers they came from the link itself.
	if err := pc.SetMulticastHopLimit(255); err != nil {
		return fail(err)
	}
	if err := pc.SetHopLimit(255); err != nil {
		return fail(err)
	}
	if err := pc.SetMulticastInterface(ifi); err != nil {
		return fail(err)
	}
	if err := pc.SetMulticastLoopback(false); err != nil {
		return fail(err)
	}
	// Router solicitations go to all-routers.
	if err := pc.JoinGroup(ifi, &net.IPAddr{IP: net.ParseIP("ff02::2")}); err != nil {
		return fail(err)
	}
	var f ipv6.ICMPFilter
	f.SetAll(true)
	f.Accept(ipv6.ICMPTypeRouterSolicitation)
	if err := pc.SetICMPFilter(&f); err != nil {
		return fail(err)
	}
	if err := pc.SetControlMessage(ipv6.FlagInterface|ipv6.FlagHopLimit, true); err != nil {
		return fail(err)
	}
	return &Advertiser{cfg: cfg, ifi: ifi, conn: conn, pc: pc}, nil
}

// Close closes the socket.
func (a *Advertiser) Close() error { return a.conn.Close() }

// send advertises lifetime to all nodes, unless one went out less than
// minGap ago (force skips that check).
func (a *Advertiser) send(lifetime time.Duration, force bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !force && time.Since(a.last) < minGap {
		return
	}
	msg := message(a.cfg.Preference, lifetime, a.ifi.HardwareAddr, a.cfg.OnLink, a.cfg.DNS)
	cm := &ipv6.ControlMessage{IfIndex: a.ifi.Index, HopLimit: 255}
	dst := &net.IPAddr{IP: allNodes.IP, Zone: a.ifi.Name}
	if _, err := a.pc.WriteTo(msg, cm, dst); err != nil {
		// Typically: no link-local address yet, right after IPv6 was
		// turned on. Say so once, not every minute.
		if a.failures == 0 {
			a.cfg.Logf("ra: advertising on %s: %v", a.ifi.Name, err)
		}
		a.failures++
		return
	}
	if a.failures > 0 {
		a.cfg.Logf("ra: advertising on %s again", a.ifi.Name)
		a.failures = 0
	}
	a.last = time.Now()
}

// Run advertises until stop is closed, then withdraws this host as a
// router and returns.
func (a *Advertiser) Run(stop <-chan struct{}) {
	solicited := make(chan struct{}, 1)
	go a.listen(solicited)

	// A few advertisements at first, so devices switch soon after start.
	initial := 3
	next := func() time.Duration {
		if initial > 0 {
			initial--
			return 4 * time.Second
		}
		// Jitter, as routers do (RFC 4861 6.2.4), so hosts sharing the link
		// don't advertise in step.
		return a.cfg.Interval/2 + rand.N(a.cfg.Interval)
	}
	a.send(a.cfg.Lifetime, true)
	t := time.NewTimer(next())
	defer t.Stop()
	for {
		select {
		case <-stop:
			for i := 0; i < finalCount; i++ {
				a.send(0, true)
				if i < finalCount-1 {
					time.Sleep(200 * time.Millisecond)
				}
			}
			a.cfg.Logf("ra: withdrew %s as a router", a.ifi.Name)
			return
		case <-solicited:
			a.send(a.cfg.Lifetime, false)
		case <-t.C:
			a.send(a.cfg.Lifetime, true)
			t.Reset(next())
		}
	}
}

// listen signals solicited for each router solicitation on the interface,
// until the socket is closed.
func (a *Advertiser) listen(solicited chan<- struct{}) {
	buf := make([]byte, 1500)
	for {
		n, cm, _, err := a.pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n < 1 || buf[0] != typeRouterSolicitation || cm == nil ||
			cm.IfIndex != a.ifi.Index || cm.HopLimit != 255 {
			continue
		}
		select {
		case solicited <- struct{}{}:
		default:
		}
	}
}
