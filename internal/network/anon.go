package network

import (
	"log"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/conntrack"
	"github.com/ascension-association/FLTR-appliance/internal/filter"
)

// Anonymous proxies: filter.AnonymousList is too large for the firewall,
// so instead of blocking it up front, network protection checks the
// connections devices make against it once a minute (anonWatch), and
// blocks the servers they reach that are on it. Cloud addresses change
// hands, so one on the list may be an ordinary app or game server now: a
// server is only blocked when false positives are unlikely, that is when
//
//   - no device got its address from a DNS lookup in the last day: an
//     app's servers are reached by name, a VPN app's are often reached by
//     address (their names are on the domain lists, so lookups for them
//     fail); and
//   - the connection carried real traffic: anonBytes, or it lasted from
//     one sweep to the next.
//
// A block lasts until the list no longer has the address, a device gets
// the address from a DNS lookup after all, or network protection
// restarts (the device then trips it again). At maxAnonBlocked, a new
// block lets go of the one no device has tried for longest, so new
// servers are always blocked; one a device tries again is blocked again.

const (
	anonSweep = time.Minute
	// anonBytes is how much traffic, both ways, a connection must carry
	// for one sweep to count it.
	anonBytes = 1 << 20
	// anonNamedFor is how long an address a device got from DNS counts as
	// an ordinary server's.
	anonNamedFor = 24 * time.Hour
	// maxAnonNamed bounds the addresses remembered from DNS answers.
	maxAnonNamed = 200_000
	// maxAnonBlocked bounds the servers blocked at once; past it the
	// stalest block makes room.
	maxAnonBlocked = 4096
)

// SourceAnonymous names filter.AnonymousList in the block events it causes.
const SourceAnonymous = filter.AnonymousList

type anonBlocker interface {
	AddIPs([]netip.Addr) error
	RemoveIPs([]netip.Addr) error
}

type anonKey struct {
	proto          uint8
	client, server netip.AddrPort
}

// anonWatch finds and blocks connections to anonymous proxies.
type anonWatch struct {
	set     atomic.Pointer[filter.AnonSet]
	blocker anonBlocker
	emit    func(BlockEvent)
	dump    func() ([]conntrack.Conn, error)
	local   func() []netip.Addr // this host's own addresses
	allow   []netip.Addr        // never blocked (-allow-ips and the defaults)
	nat64   netip.Prefix        // IPv4 servers seen through NAT64
	now     func() time.Time

	mu      sync.Mutex
	named   map[netip.Addr]time.Time // addresses from DNS answers, by when
	prev    map[anonKey]bool         // listed connections at the last sweep
	blocked map[netip.Addr]time.Time // servers blocked here, by when last tried
}

func newAnonWatch(blocker anonBlocker, emit func(BlockEvent), allow []netip.Addr) *anonWatch {
	return &anonWatch{
		blocker: blocker, emit: emit, dump: conntrack.Dump, local: localAddrs,
		allow: allow, now: time.Now,
		named: map[netip.Addr]time.Time{}, prev: map[anonKey]bool{}, blocked: map[netip.Addr]time.Time{},
	}
}

// load fetches the list and puts it in place, keeping the one in place if
// that fails. Blocked servers the new list no longer has are let go.
func (w *anonWatch) load(url string) {
	s, err := filter.LoadAnonSet(url)
	if err != nil {
		log.Printf("anonymous proxies: %v (keeping the list in place)", err)
		return
	}
	singles, ranges := s.Len()
	log.Printf("anonymous proxies: %d addresses and %d ranges from %s, checked against connections every %s", singles, ranges, url, anonSweep)
	w.setList(s)
}

func (w *anonWatch) setList(s *filter.AnonSet) {
	w.set.Store(s)
	w.mu.Lock()
	var gone []netip.Addr
	for a := range w.blocked {
		if !s.Contains(a) {
			gone = append(gone, a)
			delete(w.blocked, a)
		}
	}
	w.mu.Unlock()
	w.unblock(gone, "no longer listed")
}

// lookup takes a DNS answer: its addresses are ordinary servers', and any
// of them blocked here is let go.
func (w *anonWatch) lookup(l filter.Lookup) {
	now := w.now()
	var freed []netip.Addr
	w.mu.Lock()
	for _, a := range l.Addrs {
		a = w.v4(a)
		if !a.Is4() {
			continue
		}
		if len(w.named) >= maxAnonNamed {
			w.pruneNamed(now)
		}
		w.named[a] = now
		if _, ok := w.blocked[a]; ok {
			delete(w.blocked, a)
			freed = append(freed, a)
		}
	}
	w.mu.Unlock()
	w.unblock(freed, "a device looked it up by name ("+l.Name+")")
}

// stalestLocked returns the blocked server no device has tried for
// longest. Called with w.mu held, and w.blocked not empty.
func (w *anonWatch) stalestLocked() netip.Addr {
	var oldest netip.Addr
	var at time.Time
	for a, t := range w.blocked {
		if !oldest.IsValid() || t.Before(at) {
			oldest, at = a, t
		}
	}
	return oldest
}

// pruneNamed forgets old DNS answers, or all of them when there are too
// many recent ones. Called with w.mu held.
func (w *anonWatch) pruneNamed(now time.Time) {
	for a, t := range w.named {
		if now.Sub(t) >= anonNamedFor {
			delete(w.named, a)
		}
	}
	if len(w.named) >= maxAnonNamed {
		clear(w.named)
	}
}

func (w *anonWatch) unblock(addrs []netip.Addr, why string) {
	if len(addrs) == 0 {
		return
	}
	if err := w.blocker.RemoveIPs(addrs); err != nil {
		log.Printf("anonymous proxies: letting %v go: %v", addrs, err)
		return
	}
	log.Printf("anonymous proxies: no longer blocking %v: %s", addrs, why)
}

// v4 is the IPv4 address a connection's server has: itself, or the one
// inside the NAT64 prefix.
func (w *anonWatch) v4(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if a.Is6() && w.nat64.IsValid() && w.nat64.Contains(a) {
		b := a.As16()
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	return a
}

// sweep checks the connections open now.
func (w *anonWatch) sweep() {
	s := w.set.Load()
	if s == nil {
		return
	}
	conns, err := w.dump()
	if err != nil {
		log.Printf("anonymous proxies: reading connections: %v", err)
		return
	}
	now := w.now()
	local := w.local()
	type hit struct {
		c      conntrack.Conn
		server netip.Addr
	}
	var hits []hit
	var evicted []netip.Addr
	w.mu.Lock()
	seen := map[anonKey]bool{}
	for _, c := range conns {
		server := w.v4(c.Server.Addr())
		if !server.Is4() || !server.IsGlobalUnicast() || server.IsPrivate() || !s.Contains(server) {
			continue
		}
		client := c.Client.Addr().Unmap()
		if slices.Contains(local, client) || slices.Contains(w.allow, server) ||
			slices.ContainsFunc(filter.DefaultAllowRanges, func(p netip.Prefix) bool { return p.Contains(server) }) {
			continue // the appliance's own, or a server never blocked
		}
		if _, ok := w.blocked[server]; ok {
			w.blocked[server] = now // still tried: keep it over staler blocks
			continue
		}
		if t, ok := w.named[server]; ok && now.Sub(t) < anonNamedFor {
			continue // an ordinary server, reached by name
		}
		k := anonKey{c.Proto, c.Client, c.Server}
		seen[k] = true
		if c.BytesIn+c.BytesOut < anonBytes && !w.prev[k] {
			continue // not yet real traffic: see it again at the next sweep
		}
		if len(w.blocked) >= maxAnonBlocked {
			old := w.stalestLocked()
			if !w.blocked[old].Before(now) {
				break // every block was tried this very sweep: keep them
			}
			delete(w.blocked, old)
			evicted = append(evicted, old)
		}
		w.blocked[server] = now
		hits = append(hits, hit{c, server})
	}
	w.prev = seen
	w.mu.Unlock()
	w.unblock(evicted, "making room for newer blocks")

	for _, h := range hits {
		if err := w.blocker.AddIPs([]netip.Addr{h.server}); err != nil {
			log.Printf("anonymous proxies: blocking %s: %v", h.server, err)
			w.mu.Lock()
			delete(w.blocked, h.server)
			w.mu.Unlock()
			continue
		}
		// A DNS answer may have let the server go while it was being
		// blocked: take the block back off, or nothing would.
		w.mu.Lock()
		_, still := w.blocked[h.server]
		w.mu.Unlock()
		if !still {
			w.unblock([]netip.Addr{h.server}, "a device looked it up by name meanwhile")
			continue
		}
		log.Printf("anonymous proxies: blocked %s, which %s reached (%s port %d, %d bytes)",
			h.server, h.c.Client.Addr(), protoName(h.c.Proto), h.c.Server.Port(), h.c.BytesIn+h.c.BytesOut)
		w.emit(BlockEvent{
			Time: now.UTC(), Client: h.c.Client.Addr().Unmap().String(), Host: h.server.String(),
			List: "FireHOL Anonymous", Category: "VPNs & proxies", Source: SourceAnonymous,
			Proxy: true, Proto: protoName(h.c.Proto), Port: h.c.Server.Port(),
		})
	}
}

// run sweeps every interval until stop closes.
func (w *anonWatch) run(interval time.Duration, stop <-chan struct{}) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			w.sweep()
		}
	}
}

func protoName(p uint8) string {
	switch p {
	case protoTCP:
		return "tcp"
	case protoUDP:
		return "udp"
	}
	return "ip"
}

const (
	protoTCP = 6
	protoUDP = 17
)

// localAddrs returns this host's own addresses.
func localAddrs() []netip.Addr {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr())
		}
	}
	return out
}
