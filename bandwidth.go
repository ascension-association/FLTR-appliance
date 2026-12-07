package main

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/ascension-association/FLTR-appliance/internal/conntrack"
	"github.com/ascension-association/FLTR-appliance/internal/engine"
	"github.com/ascension-association/FLTR-appliance/internal/history"
)

// bandwidth measures what each home device moves, from the conntrack
// table's byte counters (all traffic, not just what FLTR manages), and
// credits it to the device, its user and the site, in the history's hourly
// metrics.
type bandwidth struct {
	hourly *history.Hourly
	// home reports whether an address is on the home network; whose finds
	// a device's user ("" for nobody) and how to name it ("mac ..." or
	// "ip ...").
	home  func(netip.Addr) bool
	whose func(netip.Addr) (user, device string)
	dump  func() ([]conntrack.Conn, error)

	mu      sync.Mutex
	started bool
	counted map[connKey]uint64     // bytes already credited, per connection
	hosts   map[engine.Tuple]named // the name FLTR saw for a connection
}

type connKey struct {
	id    uint32
	tuple engine.Tuple
}

type named struct {
	host string
	seen time.Time
}

// hostTTL is how long a connection's name is kept once it's gone from the
// conntrack table (or never got there).
const hostTTL = 10 * time.Minute

func newBandwidth(h *history.Hourly, home func(netip.Addr) bool, whose func(netip.Addr) (string, string)) *bandwidth {
	return &bandwidth{
		hourly: h, home: home, whose: whose, dump: conntrack.Dump,
		counted: map[connKey]uint64{}, hosts: map[engine.Tuple]named{},
	}
}

// note remembers the site name FLTR saw for a connection (from TLS SNI,
// HTTP Host or QUIC).
func (b *bandwidth) note(d engine.Decision, now time.Time) {
	if b == nil || d.Host == "" {
		return
	}
	b.mu.Lock()
	b.hosts[d.Tuple] = named{d.Host, now}
	b.mu.Unlock()
}

// tick credits the bytes moved since the last tick, and returns them per
// user and device. The first tick only takes stock: connections open when
// FLTR started aren't credited with what they moved before.
func (b *bandwidth) tick(now time.Time) (map[[2]string]int64, error) {
	if b == nil {
		return nil, nil
	}
	conns, err := b.dump()
	if err != nil {
		return nil, err
	}
	own := ownAddrs()
	b.mu.Lock()
	defer b.mu.Unlock()
	counted := make(map[connKey]uint64, len(conns))
	type credit struct{ user, device, domain string }
	sums := map[credit]int64{}
	whose := map[netip.Addr][2]string{}
	for _, c := range conns {
		client, server := c.Client.Addr(), c.Server.Addr()
		// Home devices' traffic to the internet only: not the appliance's own,
		// nor between devices at home.
		if own[client] || !b.home(client) || b.home(server) {
			continue
		}
		t := engine.Tuple{Proto: c.Proto, Client: c.Client, Server: c.Server}
		k := connKey{c.ID, t}
		total := c.BytesOut + c.BytesIn
		counted[k] = total
		prev, seen := b.counted[k]
		if !b.started {
			continue
		}
		if !seen || total < prev {
			prev = 0 // new since the last tick (or the counter was reset)
		}
		delta := int64(total - prev)
		if delta <= 0 {
			continue
		}
		w, ok := whose[client]
		if !ok {
			u, d := b.whose(client)
			w = [2]string{u, d}
			whose[client] = w
		}
		domain := server.String()
		if n, ok := b.hosts[t]; ok {
			domain = siteOf(n.host)
			b.hosts[t] = named{n.host, now}
		}
		sums[credit{w[0], w[1], domain}] += delta
	}
	b.counted, b.started = counted, true
	for k, n := range b.hosts {
		if now.Sub(n.seen) > hostTTL {
			delete(b.hosts, k)
		}
	}
	moved := map[[2]string]int64{}
	for c, n := range sums {
		b.hourly.Bytes(c.user, c.device, c.domain, n, now)
		moved[[2]string{c.user, c.device}] += n
	}
	return moved, nil
}

// siteOf names a host by its registrable domain, so a video's many servers
// ("rr3---sn-abc.googlevideo.com") add up as one site.
func siteOf(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return d
	}
	return host
}

// ownAddrs returns the appliance's own addresses.
func ownAddrs() map[netip.Addr]bool {
	own := map[netip.Addr]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return own
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			own[p.Addr().Unmap()] = true
		}
	}
	return own
}
