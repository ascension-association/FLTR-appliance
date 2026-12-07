package main

import (
	"net/netip"
	"sync"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/conntrack"
	"github.com/ascension-association/FLTR-appliance/internal/v6watch"
)

// With one-cable IPv6 steering (network -steer6), the router offering IPv6
// is no way around FLTR for devices that took the appliance as their IPv6
// router, but it still is for any that didn't: a router advertising high
// preference too, a device that ignores preference, or a Wi-Fi access
// point that blocks the appliance's advertisements. The appliance can't see those
// devices' IPv6 traffic, but it can tell them apart from steered ones: a
// steered device's IPv6 connections show in the appliance's conntrack table, and
// a device that is online through the appliance over IPv4 but never over IPv6,
// while it has a global IPv6 address, is going around it. (Devices that
// have IPv6 prefer it for the many sites that offer it, so a device in use
// makes some IPv6 connections within minutes.) Devices not in use aren't
// judged either way.

const (
	// steer6Window is how far back connections count.
	steer6Window = 15 * time.Minute
	// steer6Grace is how long after the check starts no device is judged,
	// while devices switch to the appliance and make their first connections.
	steer6Grace = 10 * time.Minute
	// steer6Every is how often the conntrack table is read.
	steer6Every = time.Minute
)

// steer6Check finds the devices that get around IPv6 steering.
type steer6Check struct {
	dump  func() ([]conntrack.Conn, error)
	macOf func(netip.Addr) string // an IPv4 neighbor's MAC address, or ""
	// blocked, if set, lists devices' IPv6 addresses that IPv6 was
	// rejected from lately (with IPv6 blocked, see filter.IPv6Seen): their
	// IPv6 came through the appliance too.
	blocked func() ([]netip.Addr, error)

	mu      sync.Mutex
	started time.Time
	last    time.Time
	v6      map[netip.Addr]time.Time // devices' IPv6 addresses seen in connections through the appliance
	v4      map[string]time.Time     // MACs of devices seen in IPv4 connections through the appliance
	around  map[string]bool          // MACs found going around, at the last check
}

func newSteer6Check(dump func() ([]conntrack.Conn, error), macOf func(netip.Addr) string, now time.Time) *steer6Check {
	return &steer6Check{dump: dump, macOf: macOf, started: now,
		v6: map[netip.Addr]time.Time{}, v4: map[string]time.Time{}, around: map[string]bool{}}
}

// internet reports whether a is an internet address, not one at home.
func internet(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate()
}

// update reads the conntrack table (at most every steer6Every) and takes
// in the connections from home devices to the internet.
func (c *steer6Check) update(now time.Time) error {
	c.mu.Lock()
	due := now.Sub(c.last) >= steer6Every
	c.mu.Unlock()
	if !due {
		return nil
	}
	conns, err := c.dump()
	if err != nil {
		return err
	}
	c.saw(conns, now)
	if c.blocked != nil {
		// Missing while IPv6 isn't blocked, or network protection hasn't
		// set it up (yet): nothing to add then.
		if addrs, err := c.blocked(); err == nil {
			c.mu.Lock()
			for _, a := range addrs {
				c.v6[a.Unmap()] = now
			}
			c.mu.Unlock()
		}
	}
	return nil
}

// saw takes in conns, seen at now.
func (c *steer6Check) saw(conns []conntrack.Conn, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.last = now
	for _, cn := range conns {
		client, server := cn.Client.Addr().Unmap(), cn.Server.Addr().Unmap()
		if !internet(server) {
			continue
		}
		if client.Is6() {
			c.v6[client] = now
		} else if mac := c.macOf(client); mac != "" {
			c.v4[mac] = now
		}
	}
	for a, t := range c.v6 {
		if now.Sub(t) > steer6Window {
			delete(c.v6, a)
		}
	}
	for m, t := range c.v4 {
		if now.Sub(t) > steer6Window {
			delete(c.v4, m)
		}
	}
}

// check returns the devices among devs (from the IPv6 watch) that get
// around IPv6 steering at now, and remembers them for aroundMAC.
func (c *steer6Check) check(devs []v6watch.Device, now time.Time) []v6watch.Device {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.around = map[string]bool{}
	if now.Sub(c.started) < steer6Grace {
		return nil
	}
	var out []v6watch.Device
	for _, d := range devs {
		if now.Sub(d.LastSeen) > steer6Window {
			continue // no recent IPv6 address
		}
		if t, ok := c.v4[d.MAC]; !ok || now.Sub(t) > steer6Window {
			continue // not in use, or not over IPv4 through the appliance either
		}
		steered := false
		for _, a := range d.Addresses {
			if t, ok := c.v6[a]; ok && now.Sub(t) <= steer6Window {
				steered = true
				break
			}
		}
		if !steered {
			out = append(out, d)
			c.around[d.MAC] = true
		}
	}
	return out
}

// aroundMAC reports whether the last check found the device with MAC mac
// going around IPv6 steering.
func (c *steer6Check) aroundMAC(mac string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.around[mac]
}
