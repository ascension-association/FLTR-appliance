// Package devinfo learns what devices on the home network are from what they
// say about themselves on it: the manufacturer of their MAC address (the
// IEEE registry), their DHCP requests (host name, vendor class, parameter
// list), multicast DNS (names, models) and SSDP/UPnP (manufacturer, model,
// friendly name). Everything stays on the appliance: FLTR only listens on the
// home network, asks it with mDNS and SSDP queries, and reads UPnP
// descriptions from the devices that offer them.
package devinfo

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Info is what is known about a device.
type Info struct {
	Manufacturer string // best guess: UPnP, then mDNS, then the MAC's vendor
	Vendor       string // from the MAC address (IEEE registry)
	PrivateMAC   bool   // the MAC is a random, locally administered one
	Hostname     string // DHCP host name, or else its mDNS host name
	Name         string // name the device gives itself ("Living Room TV")
	Model        string // e.g. "iPhone15,2", "Roku Ultra", "Chromecast"
	OS           string // Windows, Android, Apple, Linux, if recognized
	DHCPVendor   string // DHCP option 60, raw
	DHCPParams   string // DHCP option 55 as "1,3,6,15", a DHCP fingerprint
	Updated      time.Time
}

// DHCP is what a device's DHCP requests said.
type DHCP struct {
	MAC         net.HardwareAddr
	IP          netip.Addr // requested or current address, if given
	Hostname    string
	VendorClass string
	Params      []byte
}

// OS guesses the device's operating system from its vendor class and
// parameter list, or returns "".
func (d DHCP) OS() string {
	vc := strings.ToLower(d.VendorClass)
	switch {
	case strings.HasPrefix(vc, "msft"):
		return "Windows"
	case strings.Contains(vc, "android"):
		return "Android"
	case strings.HasPrefix(vc, "dhcpcd"), strings.HasPrefix(vc, "udhcp"):
		return "Linux"
	case vc == "" && appleParams(d.Params):
		return "Apple"
	}
	return ""
}

// appleParams reports whether p looks like the parameter list of iOS,
// iPadOS and macOS (1,121,3,6,15 then 119 or 108, and 252), which send no
// vendor class.
func appleParams(p []byte) bool {
	if len(p) < 7 || string(p[:5]) != "\x01\x79\x03\x06\x0f" || (p[5] != 119 && p[5] != 108) {
		return false
	}
	return strings.IndexByte(string(p), 252) >= 0
}

// Announcement is what a device said about itself in mDNS or UPnP.
type Announcement struct {
	Hostname, Name, Model, Manufacturer, OS string
}

type record struct {
	mac             net.HardwareAddr
	dhcp            DHCP
	mdns, upnp      Announcement
	updated         time.Time
	upnpFetched     time.Time // when its UPnP description was last read
	upnpDescription string    // its URL
}

// maxRecords bounds the store; the least recently updated go first.
const maxRecords = 1024

// Store holds what devices said, by MAC address, or by IP address for a
// device whose MAC address isn't known.
type Store struct {
	mu   sync.Mutex
	recs map[string]*record
	now  func() time.Time
}

// NewStore returns an empty store.
func NewStore() *Store { return &Store{recs: map[string]*record{}, now: time.Now} }

func key(mac net.HardwareAddr, ip netip.Addr) string {
	if len(mac) > 0 {
		return mac.String()
	}
	if ip.IsValid() {
		return "ip " + ip.Unmap().String()
	}
	return ""
}

// rec returns the record for mac (or ip), creating it. Call with s.mu held.
func (s *Store) rec(mac net.HardwareAddr, ip netip.Addr) *record {
	k := key(mac, ip)
	if k == "" {
		return nil
	}
	if r, ok := s.recs[k]; ok {
		r.updated = s.now()
		return r
	}
	if len(s.recs) >= maxRecords {
		var oldest string
		for k, r := range s.recs {
			if oldest == "" || r.updated.Before(s.recs[oldest].updated) {
				oldest = k
			}
		}
		delete(s.recs, oldest)
	}
	r := &record{mac: mac, updated: s.now()}
	s.recs[k] = r
	return r
}

// AddDHCP records a DHCP request.
func (s *Store) AddDHCP(d DHCP) {
	d.Hostname = clean(d.Hostname)
	d.VendorClass = clean(d.VendorClass)
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.rec(d.MAC, netip.Addr{}); r != nil {
		r.dhcp = d
	}
}

// AddMDNS records what a device announced with multicast DNS, merging it
// with what it announced before (one response may hold only some of it).
func (s *Store) AddMDNS(mac net.HardwareAddr, ip netip.Addr, a Announcement) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.rec(mac, ip); r != nil {
		merge(&r.mdns, a)
	}
}

// AddUPnP records a device's UPnP description.
func (s *Store) AddUPnP(mac net.HardwareAddr, ip netip.Addr, a Announcement) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.rec(mac, ip); r != nil {
		merge(&r.upnp, a)
	}
}

// fetchUPnP reports whether location, a device's UPnP description, is due
// to be read (it changed, or every 6 hours), and marks it read.
func (s *Store) fetchUPnP(mac net.HardwareAddr, ip netip.Addr, location string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.rec(mac, ip)
	if r == nil || (r.upnpDescription == location && s.now().Sub(r.upnpFetched) < 6*time.Hour) {
		return false
	}
	r.upnpDescription, r.upnpFetched = location, s.now()
	return true
}

func merge(dst *Announcement, a Announcement) {
	set := func(d *string, v string) {
		if v = clean(v); v != "" {
			*d = v
		}
	}
	set(&dst.Hostname, a.Hostname)
	set(&dst.Name, a.Name)
	set(&dst.Model, a.Model)
	set(&dst.Manufacturer, a.Manufacturer)
	set(&dst.OS, a.OS)
}

// Lookup returns what is known about the device with mac (if known) and
// ip.
func (s *Store) Lookup(mac net.HardwareAddr, ip netip.Addr) Info {
	var info Info
	if len(mac) > 0 {
		info.Vendor, info.PrivateMAC = Vendor(mac), Private(mac)
	}
	if s == nil {
		info.Manufacturer = info.Vendor
		return info
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// The MAC address's record, and the IP address's for what was heard
	// before the MAC address was known.
	var recs []*record
	for _, k := range []string{key(mac, netip.Addr{}), key(nil, ip)} {
		if r, ok := s.recs[k]; ok && k != "" {
			recs = append(recs, r)
		}
	}
	first := func(f func(*record) string) string {
		for _, r := range recs {
			if v := f(r); v != "" {
				return v
			}
		}
		return ""
	}
	info.Hostname = first(func(r *record) string { return or(r.dhcp.Hostname, r.mdns.Hostname) })
	info.Name = first(func(r *record) string { return or(r.mdns.Name, r.upnp.Name) })
	info.Model = first(func(r *record) string { return or(r.upnp.Model, r.mdns.Model) })
	info.OS = first(func(r *record) string { return or(r.dhcp.OS(), r.mdns.OS, r.upnp.OS) })
	info.Manufacturer = or(first(func(r *record) string { return or(r.upnp.Manufacturer, r.mdns.Manufacturer) }), info.Vendor)
	info.DHCPVendor = first(func(r *record) string { return r.dhcp.VendorClass })
	info.DHCPParams = first(func(r *record) string { return params(r.dhcp.Params) })
	for _, r := range recs {
		if r.updated.After(info.Updated) {
			info.Updated = r.updated
		}
	}
	return info
}

func or(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

func params(p []byte) string {
	var b strings.Builder
	for i, c := range p {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(int(c)))
	}
	return b.String()
}

// maxText bounds the strings devices give.
const maxText = 64

// clean makes a device-supplied string safe to show: printable, one line,
// trimmed and at most maxText runes.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == unicode.ReplacementChar:
			return -1
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > maxText {
		s = strings.TrimSpace(string(r[:maxText]))
	}
	return s
}
