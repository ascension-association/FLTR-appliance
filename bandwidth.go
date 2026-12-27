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
	"github.com/ascension-association/FLTR-appliance/internal/network"
)

// bandwidth measures what each home device moves, from the conntrack
// table's byte counters (all traffic, not just what FLTR manages), and
// credits it to the device, its user and the site, in the history's hourly
// metrics. It also times the apps in use: an app whose connections moved at
// least activeBytes for a person (or nobody's device) since the last tick
// was in use for that while, as with managed time.
type bandwidth struct {
	hourly *history.Hourly
	// home reports whether an address is on the home network; whose finds
	// a device's user ("" for nobody) and how to name it ("mac ..." or
	// "ip ...").
	home  func(netip.Addr) bool
	whose func(netip.Addr) (user, device string)
	dump  func() ([]conntrack.Conn, error)
	// activeBytes is what an app must move in a tick to count as in use;
	// every is how often tick runs, the most time one tick credits.
	activeBytes uint64
	every       time.Duration

	// notCounted, if set, reports whether an app doesn't count toward screen
	// time (see api.NotCounted); hostApp, if set, names the app of a host, for
	// connections FLTR saw only the name of.
	notCounted func(app string) bool
	hostApp    func(host string) string

	// upload, if set, takes what each device sent to each site since the
	// last tick (see upload.go).
	upload func(map[uploadKey]int64, time.Time)

	mu      sync.Mutex
	started bool
	counted map[connKey][2]uint64  // bytes already credited, per connection: sent, received
	hosts   map[engine.Tuple]named // the name and app FLTR saw for a connection
	last    time.Time              // the last tick
	// answers are the names each device's lookups gave each address (see
	// learn), for connections FLTR saw no name for: an app that doesn't
	// send one, or Encrypted Client Hello when allowed (-ech).
	answers map[[2]netip.Addr]named
}

type connKey struct {
	id    uint32
	tuple engine.Tuple
}

type named struct {
	host string
	app  string // nDPI protocol, e.g. "YouTube" from "TLS.YouTube"
	seen time.Time
}

// hostTTL is how long a connection's name is kept once it's gone from the
// conntrack table (or never got there).
const hostTTL = 10 * time.Minute

func newBandwidth(h *history.Hourly, home func(netip.Addr) bool, whose func(netip.Addr) (string, string)) *bandwidth {
	return &bandwidth{
		hourly: h, home: home, whose: whose, dump: conntrack.Dump,
		activeBytes: 64 << 10, every: time.Minute,
		counted: map[connKey][2]uint64{}, hosts: map[engine.Tuple]named{},
		answers: map[[2]netip.Addr]named{},
	}
}

// maxAnswers bounds the names kept from lookups.
const maxAnswers = 50000

// learn keeps the names client's lookups gave each address (name ->
// addresses), for hostTTL.
func (b *bandwidth) learn(client netip.Addr, addrs map[string][]string, now time.Time) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for name, list := range addrs {
		for _, s := range list {
			a, err := netip.ParseAddr(s)
			if err != nil {
				continue
			}
			k := [2]netip.Addr{client.Unmap(), a.Unmap()}
			if _, ok := b.answers[k]; !ok && len(b.answers) >= maxAnswers {
				continue
			}
			b.answers[k] = named{host: name, seen: now}
		}
	}
}

// answered is the name client last looked up that gave server, or "".
func (b *bandwidth) answered(client, server netip.Addr) string {
	return b.answers[[2]netip.Addr{client.Unmap(), server.Unmap()}].host
}

// note remembers the site name FLTR saw for a connection (from TLS SNI,
// HTTP Host or QUIC), and its app.
func (b *bandwidth) note(d engine.Decision, now time.Time) {
	app := appOf(d.Class)
	if b == nil || (d.Host == "" && app == "") {
		return
	}
	b.mu.Lock()
	b.hosts[d.Tuple] = named{d.Host, app, now}
	b.mu.Unlock()
}

// appOf names the app of an nDPI classification: "YouTube" for
// "TLS.YouTube", "TLS" for a TLS connection to no app nDPI knows.
func appOf(class string) string {
	if i := strings.LastIndexByte(class, '.'); i >= 0 {
		class = class[i+1:]
	}
	if class == "Unknown" {
		return ""
	}
	return class
}

// webApps are what nDPI calls a connection to a website it knows no app
// for; their time is also kept per site (history.Entry.SiteSeconds).
var webApps = map[string]bool{"TLS": true, "QUIC": true, "HTTP": true}

// movedBytes is what devices moved in a tick, by user and device, without
// background services (see backgroundName): what a person online moves, not
// a phone left charging that updates its apps and backs up its photos.
type movedBytes struct {
	all     map[[2]string]int64
	counted map[[2]string]int64 // without the apps that don't count toward screen time
}

// tick credits the bytes moved since the last tick, and returns them per
// user and device. The first tick only takes
// stock: connections open when FLTR started aren't credited with what they
// moved before.
func (b *bandwidth) tick(now time.Time) (movedBytes, error) {
	if b == nil {
		return movedBytes{}, nil
	}
	conns, err := b.dump()
	if err != nil {
		return movedBytes{}, err
	}
	own := ownAddrs()
	b.mu.Lock()
	defer b.mu.Unlock()
	counted := make(map[connKey][2]uint64, len(conns))
	type credit struct{ user, device, domain string }
	sums := map[credit]int64{}
	sent := map[uploadKey]int64{}
	moved := movedBytes{map[[2]string]int64{}, map[[2]string]int64{}}
	type use struct{ user, device, app string }
	apps := map[use]uint64{}
	sites := map[use]uint64{} // app is the site, for webApps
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
		cur := [2]uint64{c.BytesOut, c.BytesIn}
		counted[k] = cur
		prev, seen := b.counted[k]
		if !b.started {
			continue
		}
		if !seen || cur[0] < prev[0] || cur[1] < prev[1] {
			prev = [2]uint64{} // new since the last tick (or the counter was reset)
		}
		up := int64(cur[0] - prev[0])
		delta := up + int64(cur[1]-prev[1])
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
		// Without a name from the connection itself, the name the device
		// looked up that gave this server.
		dnsName := b.answered(client, server)
		name, app := dnsName, ""
		if dnsName != "" {
			domain = siteOf(dnsName)
		}
		// Kept with the connection, which may outlast the lookup's answer: a
		// phone's Wi-Fi calling tunnel stays up for hours.
		if _, ok := b.hosts[t]; !ok && dnsName != "" {
			b.hosts[t] = named{host: dnsName}
		}
		if n, ok := b.hosts[t]; ok {
			host := n.host
			if host == "" {
				host = dnsName
			}
			if host != "" {
				domain = siteOf(host)
				name = host
			}
			if app = n.app; app != "" {
				u := use{w[0], w[1], n.app}
				if u.user != "" {
					u.device = "" // a person's time, whichever device
				}
				apps[u] += uint64(delta)
				if webApps[n.app] && host != "" {
					u.app = siteOf(host)
					sites[u] += uint64(delta)
				}
			}
			n.seen = now
			b.hosts[t] = n
		}
		sums[credit{w[0], w[1], domain}] += delta
		if up > 0 {
			sent[uploadKey{w[0], w[1], domain}] += up
		}
		// A connection without a name counts: nothing says it's background.
		if name == "" || !backgroundName(name) {
			moved.all[w] += delta
			if app == "" && name != "" && b.hostApp != nil {
				app = b.hostApp(name)
			}
			if app == "" || b.notCounted == nil || !b.notCounted(app) {
				moved.counted[w] += delta
			}
		}
	}
	// The time since the last tick, at most one interval: after a pause
	// (FLTR busy, or the clock jumped) the apps weren't watched.
	since := now.Sub(b.last)
	if b.last.IsZero() || since > b.every {
		since = b.every
	}
	if b.started && since > 0 {
		for u, n := range apps {
			if n >= b.activeBytes {
				b.hourly.Active(u.user, u.device, u.app, since, now)
			}
		}
		for u, n := range sites {
			if n >= b.activeBytes {
				b.hourly.ActiveSite(u.user, u.device, u.app, since, now)
			}
		}
	}
	b.counted, b.started, b.last = counted, true, now
	for k, n := range b.hosts {
		if now.Sub(n.seen) > hostTTL {
			delete(b.hosts, k)
		}
	}
	for k, n := range b.answers {
		if now.Sub(n.seen) > hostTTL {
			delete(b.answers, k)
		}
	}
	for c, n := range sums {
		b.hourly.Bytes(c.user, c.device, c.domain, n, now)
	}
	if b.upload != nil && b.started {
		b.upload(sent, now)
	}
	return moved, nil
}

// movedByGroup adds up tick's bytes per person, as allowance groups. Devices
// that aren't anyone's are left out.
func movedByGroup(moved map[[2]string]int64) map[string]int64 {
	sums := map[string]int64{}
	for k, n := range moved {
		if k[0] != "" {
			sums["user:"+k[0]] += n
		}
	}
	return sums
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

// lookedUp takes a device's lookups from network protection: how many
// times it looked up each site, into the history, and the addresses they
// gave, to name its connections by.
func lookedUp(b *bandwidth, h *history.Hourly, e network.NetEvent, now time.Time) {
	client, err := netip.ParseAddr(e.Client)
	if b == nil || err != nil {
		return
	}
	user, device := b.whose(client)
	sites := map[string]int64{}
	for name, n := range e.Lookups {
		sites[siteOf(name)] += int64(n)
	}
	for site, n := range sites {
		h.Lookups(user, device, site, n, now)
	}
	b.learn(client, e.Addrs, now)
}

// forgetClient drops the lookups made from client: the address passed to
// another device.
func (b *bandwidth) forgetClient(client netip.Addr) {
	if b == nil {
		return
	}
	client = client.Unmap()
	b.mu.Lock()
	defer b.mu.Unlock()
	for k := range b.answers {
		if k[0] == client {
			delete(b.answers, k)
		}
	}
}

// lookedUpBy returns the addresses client's lookups gave it lately (within
// hostTTL), for a device held to them (see scan.go).
func (b *bandwidth) lookedUpBy(client netip.Addr) []netip.Addr {
	if b == nil {
		return nil
	}
	client = client.Unmap()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []netip.Addr
	for k := range b.answers {
		if k[0] == client {
			out = append(out, k[1])
		}
	}
	return out
}
