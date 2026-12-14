package network

import (
	"net/netip"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/ascension-association/FLTR-appliance/internal/filter"
)

// lookupReporter sums up the resolver's answers per device and reports them
// once a minute as EventLookups: how many times each name was looked up,
// and the addresses it gave, so fltr can name connections by them.
type lookupReporter struct {
	emit func(NetEvent)

	mu      sync.Mutex
	clients map[netip.Addr]*clientLookups
}

type clientLookups struct {
	counts map[string]int
	addrs  map[string]map[string]bool
}

// Bounds per device and minute, so a device looking up random names can't
// grow a report without limit.
const (
	maxLookupNames = 500
	maxNameAddrs   = 16
	// namesPerEvent keeps each report's line well under the supervisor's
	// line limit.
	namesPerEvent = 100
)

func newLookupReporter(emit func(NetEvent)) *lookupReporter {
	return &lookupReporter{emit: emit, clients: map[netip.Addr]*clientLookups{}}
}

// record adds one answered lookup. A name is counted once per A lookup
// (browsers ask for A, AAAA and HTTPS at once); every type's addresses
// are kept. The appliance's own lookups (fltr health) aren't counted.
func (r *lookupReporter) record(l filter.Lookup) {
	if !l.Client.IsValid() || l.Client.IsLoopback() || l.Name == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.clients[l.Client]
	if c == nil {
		c = &clientLookups{counts: map[string]int{}, addrs: map[string]map[string]bool{}}
		r.clients[l.Client] = c
	}
	if _, known := c.counts[l.Name]; !known && len(c.counts) >= maxLookupNames {
		return
	}
	if l.Type == dns.TypeA {
		c.counts[l.Name]++
	} else if _, ok := c.counts[l.Name]; !ok {
		c.counts[l.Name] = 0
	}
	for _, a := range l.Addrs {
		set := c.addrs[l.Name]
		if set == nil {
			set = map[string]bool{}
			c.addrs[l.Name] = set
		}
		if len(set) < maxNameAddrs {
			set[a.String()] = true
		}
	}
}

// flush reports what each device looked up since the last flush.
func (r *lookupReporter) flush() {
	r.mu.Lock()
	clients := r.clients
	r.clients = map[netip.Addr]*clientLookups{}
	r.mu.Unlock()
	for client, c := range clients {
		var e NetEvent
		names := 0
		send := func() {
			if names > 0 {
				r.emit(e)
			}
			e = NetEvent{Kind: EventLookups, Client: client.String(), Lookups: map[string]int{}, Addrs: map[string][]string{}}
			names = 0
		}
		send()
		for name, n := range c.counts {
			if n > 0 {
				e.Lookups[name] = n
			}
			for a := range c.addrs[name] {
				e.Addrs[name] = append(e.Addrs[name], a)
			}
			if names++; names >= namesPerEvent {
				send()
			}
		}
		send()
	}
}

// run flushes every interval until stop closes.
func (r *lookupReporter) run(interval time.Duration, stop <-chan struct{}) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			r.flush()
		}
	}
}
