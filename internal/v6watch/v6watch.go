// Package v6watch notices IPv6 on the home network: whether the router
// offers it, and which devices took it up.
//
// FLTR turns IPv6 off, but with ARP steering it can only steer IPv4: when
// the router offers IPv6, a device can reach the internet over it straight
// through the router, around FLTR. The appliance never sees that traffic. It can
// hear the multicast IPv6 runs on, though: the router's advertisements, and
// each device's neighbor messages, such as the duplicate-address check it
// makes before using a new address. So it can tell the parent that IPv6 is
// on, and which devices have it. It can't tell how much they use it, and a
// switch or Wi-Fi access point that filters multicast hides the messages.
package v6watch

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// ICMPv6 message types (RFC 4861).
const (
	typeRS = 133
	typeRA = 134
	typeNS = 135
	typeNA = 136
)

const (
	// minOffer is how long an advertisement keeps IPv6 counted as offered
	// when its router lifetime is shorter: routers advertise every 10
	// minutes or so, and one missed advertisement shouldn't end it.
	minOffer = 30 * time.Minute
	// deviceWindow is how recently a device must have shown an IPv6
	// address to be reported.
	deviceWindow = 24 * time.Hour
	maxDevices   = 256
	// maxPrefixes bounds the prefixes remembered: a home network has one or
	// two, and anyone on it can send advertisements.
	maxPrefixes = 16
)

// global is the global unicast range: addresses that reach the internet.
// Link-local and unique local (fc00::/7) ones don't.
var global = netip.MustParsePrefix("2000::/3")

// Device is a device seen with a global IPv6 address.
type Device struct {
	MAC       string
	Addresses []netip.Addr // newest last
	LastSeen  time.Time
}

// Report is what Watch has seen.
type Report struct {
	// Since is when the router started offering IPv6, and LastAdvert its
	// latest advertisement that offered it.
	Since, LastAdvert time.Time
	Router            string         // the advertising router's MAC address
	Prefixes          []netip.Prefix // global prefixes devices may take addresses from
	DHCPv6            bool           // the router hands out addresses with DHCPv6
	Devices           []Device       // seen within the last day, most recent first
}

// Watch keeps what the IPv6 messages it's given show. Its zero value is not
// usable; use New.
type Watch struct {
	now func() time.Time

	mu       sync.Mutex
	router   string
	since    time.Time // zero while not offered
	lastRA   time.Time
	until    time.Time                  // the offer lapses after this without a new advertisement
	prefixes map[netip.Prefix]time.Time // until when each is valid
	dhcp     bool
	devices  map[string]*Device
}

// New returns a Watch reading the time from now (time.Now if nil).
func New(now func() time.Time) *Watch {
	if now == nil {
		now = time.Now
	}
	return &Watch{now: now, prefixes: map[netip.Prefix]time.Time{}, devices: map[string]*Device{}}
}

// Handle takes one Ethernet frame. Anything but the ICMPv6 neighbor
// discovery messages it uses is ignored.
func (w *Watch) Handle(frame []byte) {
	if len(frame) < 14+40+8 || binary.BigEndian.Uint16(frame[12:14]) != 0x86dd {
		return
	}
	srcMAC := net.HardwareAddr(frame[6:12]).String()
	ip6 := frame[14:]
	if ip6[0]>>4 != 6 || ip6[6] != 58 { // ICMPv6 right after the header
		return
	}
	src := netip.AddrFrom16([16]byte(ip6[8:24]))
	msg := ip6[40:]
	if n := int(binary.BigEndian.Uint16(ip6[4:6])); n < len(msg) {
		msg = msg[:n]
	}
	if len(msg) < 8 {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	switch msg[0] {
	case typeRA:
		w.advert(srcMAC, msg, now)
	case typeRS:
		w.saw(srcMAC, src, now)
	case typeNS, typeNA:
		if len(msg) < 24 {
			return
		}
		target := netip.AddrFrom16([16]byte(msg[8:24]))
		if msg[0] == typeNA || src.IsUnspecified() {
			// An unsolicited advertisement of its own address, or a
			// duplicate-address check (from ::) for a new one.
			w.saw(srcMAC, target, now)
		}
		w.saw(srcMAC, src, now)
	}
}

// advert records a router advertisement from mac.
func (w *Watch) advert(mac string, msg []byte, now time.Time) {
	if len(msg) < 16 {
		return
	}
	lifetime := time.Duration(binary.BigEndian.Uint16(msg[6:8])) * time.Second
	managed := msg[5]&0x80 != 0
	var prefixes []netip.Prefix
	var valid []time.Duration // each prefix's valid lifetime
	opts := msg[16:]
	for len(opts) >= 8 {
		n := int(opts[1]) * 8
		if n == 0 || n > len(opts) {
			break
		}
		// A prefix information option (type 3) that devices may make
		// addresses from (the A flag), and that's still valid.
		if opts[0] == 3 && n >= 32 && opts[3]&0x40 != 0 && binary.BigEndian.Uint32(opts[4:8]) > 0 {
			p, err := netip.AddrFrom16([16]byte(opts[16:32])).Prefix(int(opts[2]))
			if err == nil && global.Overlaps(p) {
				prefixes = append(prefixes, p)
				valid = append(valid, time.Duration(binary.BigEndian.Uint32(opts[4:8]))*time.Second)
			}
		}
		opts = opts[n:]
	}
	if lifetime == 0 || (len(prefixes) == 0 && !managed) {
		// No default route, or no addresses to reach the internet with:
		// this router isn't (or is no longer) offering IPv6.
		if mac == w.router {
			w.end()
		}
		return
	}
	if w.since.IsZero() {
		w.since = now
		clear(w.prefixes)
	}
	w.router, w.lastRA, w.dhcp = mac, now, managed
	delete(w.devices, mac) // its own messages, heard before it advertised
	w.until = now.Add(max(lifetime, minOffer))
	for i, p := range prefixes {
		if _, ok := w.prefixes[p]; !ok && len(w.prefixes) >= maxPrefixes {
			w.dropSoonestPrefix()
		}
		// At least as long as IPv6 counts as offered, so a prefix with a
		// short valid lifetime doesn't drop out between advertisements.
		w.prefixes[p] = now.Add(max(valid[i], minOffer))
	}
}

// dropSoonestPrefix forgets the prefix whose valid lifetime ends first.
func (w *Watch) dropSoonestPrefix() {
	var soonest netip.Prefix
	var at time.Time
	for p, until := range w.prefixes {
		if !soonest.IsValid() || until.Before(at) {
			soonest, at = p, until
		}
	}
	delete(w.prefixes, soonest)
}

func (w *Watch) end() {
	w.since, w.until, w.router, w.dhcp = time.Time{}, time.Time{}, "", false
	clear(w.prefixes)
}

// saw records that the device mac uses addr, if it's a global address.
func (w *Watch) saw(mac string, addr netip.Addr, now time.Time) {
	if !global.Contains(addr) || mac == w.router {
		return
	}
	d := w.devices[mac]
	if d == nil {
		if len(w.devices) >= maxDevices {
			w.dropOldest()
		}
		d = &Device{MAC: mac}
		w.devices[mac] = d
	}
	d.LastSeen = now
	if i := slices.Index(d.Addresses, addr); i >= 0 {
		d.Addresses = slices.Delete(d.Addresses, i, i+1)
	}
	d.Addresses = append(d.Addresses, addr)
	if len(d.Addresses) > 4 {
		d.Addresses = slices.Clone(d.Addresses[len(d.Addresses)-4:])
	}
}

func (w *Watch) dropOldest() {
	var oldest *Device
	for _, d := range w.devices {
		if oldest == nil || d.LastSeen.Before(oldest.LastSeen) {
			oldest = d
		}
	}
	if oldest != nil {
		delete(w.devices, oldest.MAC)
	}
}

// Report returns what was seen, and whether the router offers IPv6 now.
func (w *Watch) Report() (Report, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	if !w.since.IsZero() && now.After(w.until) {
		w.end()
	}
	for mac, d := range w.devices {
		if now.Sub(d.LastSeen) > deviceWindow {
			delete(w.devices, mac)
		}
	}
	r := Report{Since: w.since, LastAdvert: w.lastRA, Router: w.router, DHCPv6: w.dhcp}
	for p, until := range w.prefixes {
		if now.After(until) {
			delete(w.prefixes, p) // no longer valid
			continue
		}
		r.Prefixes = append(r.Prefixes, p)
	}
	slices.SortFunc(r.Prefixes, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	for _, d := range w.devices {
		c := *d
		c.Addresses = slices.Clone(d.Addresses)
		r.Devices = append(r.Devices, c)
	}
	slices.SortFunc(r.Devices, func(a, b Device) int { return b.LastSeen.Compare(a.LastSeen) })
	return r, !w.since.IsZero()
}
