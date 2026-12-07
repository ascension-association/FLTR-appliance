package main

import (
	"net/netip"
	"sync"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/conntrack"
)

// Devices whose replies go around the appliance (see filter.AddSNAT4): with one
// cable, some routers send replies straight back to devices, around ARP
// steering. The appliance sees the devices' connections but never a reply, and
// TCP then goes unfiltered. oneWay spots them in the conntrack table and has
// network protection masquerade their IPv4, so replies come back through
// the appliance.

const (
	// oneWayEvery is how often the conntrack table is read.
	oneWayEvery = time.Minute
	// oneWayMin is how many TCP connections to the internet a device must
	// have open for its minute to be judged.
	oneWayMin = 5
	// oneWayRuns is how many minutes in a row a device must have had no
	// reply to any of them.
	oneWayRuns = 2
	// oneWayHold is how long a device stays masqueraded after it was last
	// seen with connections; renewed while it has some.
	oneWayHold = 6 * time.Hour
)

// oneWayDevice is a device found with one-way traffic.
type oneWayDevice struct {
	IP    netip.Addr
	MAC   string
	Since time.Time
	last  time.Time // last seen with connections
	renew time.Time // when its masquerading was last renewed
}

type oneWay struct {
	dump  func() ([]conntrack.Conn, error)
	home  func(netip.Addr) bool
	own   func() map[netip.Addr]bool
	macOf func(netip.Addr) string
	snat  func(addr netip.Addr, d time.Duration) error

	mu    sync.Mutex
	last  time.Time
	runs  map[netip.Addr]int
	fixed map[netip.Addr]*oneWayDevice
}

func newOneWay(dump func() ([]conntrack.Conn, error), home func(netip.Addr) bool, macOf func(netip.Addr) string,
	snat func(netip.Addr, time.Duration) error) *oneWay {
	return &oneWay{dump: dump, home: home, own: ownAddrs, macOf: macOf, snat: snat,
		runs: map[netip.Addr]int{}, fixed: map[netip.Addr]*oneWayDevice{}}
}

// update reads the conntrack table (at most every oneWayEvery) and
// returns the devices newly found with one-way traffic, now masqueraded.
func (o *oneWay) update(now time.Time) ([]oneWayDevice, error) {
	o.mu.Lock()
	due := now.Sub(o.last) >= oneWayEvery
	o.mu.Unlock()
	if !due {
		return nil, nil
	}
	conns, err := o.dump()
	if err != nil {
		return nil, err
	}
	return o.saw(conns, now), nil
}

// saw judges a minute's conntrack table, conns, seen at now.
func (o *oneWay) saw(conns []conntrack.Conn, now time.Time) []oneWayDevice {
	own := o.own()
	type tally struct{ tcp, replied int }
	per := map[netip.Addr]*tally{}
	for _, c := range conns {
		client, server := c.Client.Addr().Unmap(), c.Server.Addr().Unmap()
		if !client.Is4() || own[client] || !o.home(client) || !internet(server) {
			continue
		}
		t := per[client]
		if t == nil {
			t = &tally{}
			per[client] = t
		}
		if c.Proto == 6 {
			t.tcp++
			if c.BytesIn > 0 {
				t.replied++
			}
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.last = now
	var found []oneWayDevice
	for ip, t := range per {
		if d := o.fixed[ip]; d != nil {
			d.last = now
			if now.Sub(d.renew) >= time.Hour {
				if err := o.snat(ip, oneWayHold); err == nil {
					d.renew = now
				}
			}
			continue
		}
		if t.tcp >= oneWayMin && t.replied == 0 {
			o.runs[ip]++
		} else {
			o.runs[ip] = 0
		}
		if o.runs[ip] < oneWayRuns {
			continue
		}
		delete(o.runs, ip)
		if err := o.snat(ip, oneWayHold); err != nil {
			continue
		}
		d := &oneWayDevice{IP: ip, MAC: o.macOf(ip), Since: now, last: now, renew: now}
		o.fixed[ip] = d
		found = append(found, *d)
	}
	for ip := range o.runs {
		if per[ip] == nil {
			delete(o.runs, ip)
		}
	}
	for ip, d := range o.fixed {
		if now.Sub(d.last) > oneWayHold {
			delete(o.fixed, ip) // its masquerading has timed out too
		}
	}
	return found
}

// devices returns the devices masqueraded now.
func (o *oneWay) devices() []oneWayDevice {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]oneWayDevice, 0, len(o.fixed))
	for _, d := range o.fixed {
		out = append(out, *d)
	}
	return out
}
