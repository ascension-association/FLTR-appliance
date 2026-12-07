package steer

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// Exclusions are devices never steered, by IP or MAC address: Wi-Fi access
// points and extenders, other routers or filters, or anything that must
// keep talking to the router directly. The zero value excludes nothing; a
// nil *Exclusions too.
type Exclusions struct {
	mu   sync.Mutex
	ips  map[netip.Addr]bool
	macs map[string]bool
}

// ParseExclusions reads comma-separated IPv4 and MAC addresses.
func ParseExclusions(csv string) (*Exclusions, error) {
	e := &Exclusions{}
	for _, f := range strings.Split(csv, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if ip, err := netip.ParseAddr(f); err == nil && ip.Unmap().Is4() {
			e.AddIP(ip)
			continue
		}
		mac, err := net.ParseMAC(f)
		if err != nil || len(mac) != 6 {
			return nil, fmt.Errorf("exclude %q: not an IPv4 or MAC address", f)
		}
		e.AddMAC(mac)
	}
	return e, nil
}

// AddIP excludes the device at ip.
func (e *Exclusions) AddIP(ip netip.Addr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ips == nil {
		e.ips = map[netip.Addr]bool{}
	}
	e.ips[ip.Unmap()] = true
}

// AddMAC excludes the device with mac, and reports whether it wasn't already.
func (e *Exclusions) AddMAC(mac net.HardwareAddr) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.macs == nil {
		e.macs = map[string]bool{}
	}
	k := mac.String()
	if e.macs[k] {
		return false
	}
	e.macs[k] = true
	return true
}

// Has reports whether the device at ip with mac (either may be unset) is excluded.
func (e *Exclusions) Has(ip netip.Addr, mac net.HardwareAddr) bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return (ip.IsValid() && e.ips[ip.Unmap()]) || (len(mac) > 0 && e.macs[mac.String()])
}

// Merge returns the devices in e or o.
func (e *Exclusions) Merge(o *Exclusions) *Exclusions {
	m := &Exclusions{}
	for _, x := range []*Exclusions{e, o} {
		if x == nil {
			continue
		}
		x.mu.Lock()
		for ip := range x.ips {
			m.AddIP(ip)
		}
		for k := range x.macs {
			mac, _ := net.ParseMAC(k)
			m.AddMAC(mac)
		}
		x.mu.Unlock()
	}
	return m
}

// Len returns how many addresses are excluded.
func (e *Exclusions) Len() int {
	if e == nil {
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.ips) + len(e.macs)
}
