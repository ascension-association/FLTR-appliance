// Package mobile is the Go side of the FLTR Android app's on-device
// protection ("Protect this phone"), bound into the app with gomobile. The
// app opens a VPN that routes only the resolver addresses below, with
// those as its DNS servers, and the addresses to block (BlockedRoutes), and
// hands the VPN's file descriptor to
// Protection.Start; the appliance's own filter (internal/filter) answers
// every lookup, with the appliance's default lists, kept on disk and
// refreshed once a day.
//
// The app excludes itself from the VPN, so this package's own lookups,
// list downloads and upstream queries go straight to the network.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"github.com/ascension-association/FLTR-appliance/internal/carry"
	"github.com/ascension-association/FLTR-appliance/internal/dnstun"
	"github.com/ascension-association/FLTR-appliance/internal/filter"
)

// The VPN's addresses: the app gives the phone ClientV4 and ClientV6, and
// routes ResolverV4 and ResolverV6, its DNS servers, into the VPN. With
// ClientV4 it must route CarriedRoutes too: WhatsApp sends its calls from the
// VPN's IPv4 address, and they fail if they go around the VPN.
const (
	ResolverV4 = "10.111.222.1"
	ClientV4   = "10.111.222.2"
	ResolverV6 = "fd66:6c74:7200::1"
	ClientV6   = "fd66:6c74:7200::2"
)

// operaDNS are the DNS servers built into Opera Mini, used by address:
// Cloudflare's for encrypted DNS, and Google's, which it asks when the
// phone's own DNS doesn't find a site. Unencrypted lookups sent to them are
// answered here. Their other addresses (1.0.0.1, 8.8.4.4, IPv6) aren't
// blocked, so a phone with either as its Private DNS provider still has
// internet.
var operaDNS = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}

// BlockedRoutes are the networks the app also routes into the VPN, separated
// by spaces, so that connections to them are refused, and lookups answered
// here: apps reach them by address, without a lookup to block.
func BlockedRoutes() string {
	var routes []string
	for _, a := range operaDNS {
		routes = append(routes, netip.PrefixFrom(a, a.BitLen()).String())
	}
	for _, p := range filter.OperaRanges {
		routes = append(routes, p.String())
	}
	return strings.Join(routes, " ")
}

// CarriedRoutes are the networks the app also routes into the VPN, separated
// by spaces, whose connections are passed on (internal/carry): Meta's IPv4
// ones, for WhatsApp's calls. Its lookups are filtered like any app's.
func CarriedRoutes() string {
	var routes []string
	for _, p := range carried() {
		routes = append(routes, p.String())
	}
	return strings.Join(routes, " ")
}

func carried() []netip.Prefix {
	var ps []netip.Prefix
	for _, p := range filter.DefaultAllowRanges {
		if p.Addr().Is4() {
			ps = append(ps, p)
		}
	}
	return ps
}

// memoryLimit is the Go runtime's soft memory limit in the app.
const memoryLimit = 64 << 20

// Upstreams are the resolvers allowed lookups go to: the appliance's
// defaults (-upstream, -upstream2).
var Upstreams = []string{"4.150.168.57:53", "104.197.28.121:53"}

// Protection is the phone's filter. Make one with NewProtection.
type Protection struct {
	dir   string
	lists *lists
	bl    atomic.Pointer[filter.CompactBlocklist]
	ss    *filter.SafeSearch

	// home, when set, is the appliance's resolver: at home it filters
	// already, so lookups go to it unfiltered.
	home atomic.Pointer[string]

	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}

	count blockCount
}

// NewProtection returns the filter, keeping its lists and counts in dir
// (the app's files directory). It loads the lists it has on disk.
func NewProtection(dir string) *Protection {
	// A soft ceiling: the runtime collects harder near it instead of
	// growing, and returns what it frees. The lists take about 34 MB.
	debug.SetMemoryLimit(memoryLimit)
	// One core is plenty for a phone's lookups. With several, a slow phone
	// short of memory took over a minute to load the lists, most of it in
	// the kernel; with one, ten seconds.
	runtime.GOMAXPROCS(1)
	p := &Protection{dir: dir, lists: newLists(filepath.Join(dir, "lists"))}
	p.count.path = filepath.Join(dir, "blocked-today")
	p.count.load()
	p.reload()
	p.ss = filter.NewSafeSearch(Upstreams...)
	p.ss.SetLists(current{p})
	p.ss.SetOnBlock(func(b filter.Block) {
		if !b.Allowed {
			p.count.add(time.Now())
		}
	})
	return p
}

// reload builds the block list again from the lists on disk, as the
// appliance builds its own: its allowlists and allowed domains, the lists,
// its single domains and the force-blocked ones. A list not downloaded yet
// is left out until it is.
func (p *Protection) reload() {
	var b filter.CompactBuilder
	for _, d := range filter.DefaultAllowDomains {
		b.Allow(d)
	}
	for _, u := range filter.DefaultAllowlists {
		p.lists.read(u, b.LoadAllowReader)
	}
	for _, u := range listURLs() {
		p.lists.read(u, func(r io.Reader) int { return b.LoadReaderFrom(u, r) })
	}
	for _, src := range domainSources() {
		for _, d := range src.Domains {
			b.AddFrom(src.Name, d)
		}
	}
	for _, src := range forceSources() {
		for _, d := range src.Domains {
			b.ForceBlockFrom(src.Name, d)
		}
	}
	p.bl.Store(b.Build())
	// Building takes several times the finished lists' memory: give it
	// back to Android now rather than whenever the runtime gets to it.
	debug.FreeOSMemory()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	log.Printf("protection: %d domains blocked; memory in use %.0f MB, held %.0f MB",
		p.bl.Load().Len(), float64(m.HeapInuse)/1e6, float64(m.Sys-m.HeapReleased)/1e6)
}

// current is the block list in use, swapped whole on each reload.
type current struct{ p *Protection }

func (c current) Source(qname string) (string, string, bool) { return c.p.bl.Load().Source(qname) }
func (c current) Locked(qname string) bool                   { return c.p.bl.Load().Locked(qname) }

// listURLs are the lists the phone loads: the appliance's defaults, and
// search engines without safe search.
func listURLs() []string {
	return append(append([]string(nil), filter.DefaultBlocklists...), filter.NoSafeSearchBlocklist)
}

// domainSources are the single domains blocked besides the lists, as on
// the appliance: its own list, encrypted DNS bootstraps and Opera's proxies
// that would get around the filter, and the test sites.
func domainSources() []filter.DomainSource {
	srcs := []filter.DomainSource{
		{Name: filter.SourceBuiltinBlock, Domains: filter.DefaultBlockDomains},
		{Name: filter.SourceBypass, Domains: filter.DefaultBypassDomains},
		{Name: filter.SourceVPNDomains, Domains: filter.OperaDomains},
	}
	return append(srcs, filter.TestSources(listURLs())...)
}

func forceSources() []filter.DomainSource {
	return []filter.DomainSource{
		{Name: filter.SourceForceBlock, Domains: filter.DefaultForceBlockDomains, Force: true},
		{Name: filter.SourceForceTracking, Domains: filter.DefaultForceBlockTracking, Force: true},
		filter.TestPageSource(),
	}
}

// Start answers the lookups arriving on the VPN with file descriptor fd,
// which Protection then owns and closes on Stop; mtu is the VPN's MTU. A
// running filter is stopped first.
func (p *Protection) Start(fd int, mtu int) error {
	if fd < 0 {
		return errors.New("no VPN file descriptor")
	}
	p.Stop()
	// Non-blocking, so the runtime's poller reads it and Stop's Close ends a read.
	if err := syscall.SetNonblock(fd, true); err != nil {
		return fmt.Errorf("VPN file descriptor: %w", err)
	}
	tun := os.NewFile(uintptr(fd), "fltr-vpn")
	if tun == nil {
		return errors.New("bad VPN file descriptor")
	}
	srv := &dnstun.Server{
		Resolver: append([]netip.Addr{netip.MustParseAddr(ResolverV4), netip.MustParseAddr(ResolverV6)}, operaDNS...),
		MTU:      mtu,
		Handler:  dns.HandlerFunc(p.serveDNS),
	}
	c, err := carry.New(tun, mtu, netip.MustParseAddr(ClientV4), carried(), nil)
	if err != nil {
		tun.Close()
		return err
	}
	srv.Other = c.Packet
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	p.mu.Lock()
	p.cancel, p.done = cancel, done
	p.mu.Unlock()
	go func() {
		defer close(done)
		if err := srv.Serve(ctx, tun); err != nil && ctx.Err() == nil {
			log.Printf("protection: the VPN closed: %v", err)
		}
		tun.Close()
		c.Close()
	}()
	go p.count.saveEvery(ctx, 30*time.Second)
	return nil
}

// Stop stops answering, and closes the VPN's file descriptor.
func (p *Protection) Stop() {
	p.mu.Lock()
	cancel, done := p.cancel, p.done
	p.cancel, p.done = nil, nil
	p.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	<-done
	p.count.save()
}

// serveDNS answers one lookup: filtered, or at home passed to the appliance.
func (p *Protection) serveDNS(w dns.ResponseWriter, r *dns.Msg) {
	if home := p.home.Load(); home != nil && *home != "" {
		c := &dns.Client{Timeout: 2 * time.Second}
		if in, _, err := c.Exchange(r, *home); err == nil {
			w.WriteMsg(in)
			return
		}
		// The appliance didn't answer: filter here instead.
	}
	p.ss.ServeDNS(w, r)
}

// SetHomeResolver passes lookups to the appliance's resolver at addr (an
// IP address, port 53 assumed) unfiltered, since it filters them already;
// "" filters them here again. The app sets it while the phone is on the
// home Wi-Fi of the appliance it's paired with.
func (p *Protection) SetHomeResolver(addr string) {
	addr = strings.TrimSpace(addr)
	if addr != "" {
		if ip, err := netip.ParseAddr(addr); err == nil {
			addr = netip.AddrPortFrom(ip, 53).String()
		}
	}
	p.home.Store(&addr)
}

// RefreshLists downloads the lists that are a day old or more (or missing),
// keeping the copy on disk when a download fails, then loads them again if
// any changed. It returns how many lists failed, or an error if every list
// did.
func (p *Protection) RefreshLists() (int, error) {
	urls := append(listURLs(), filter.DefaultAllowlists...)
	before := p.lists.changed
	failed, err := p.lists.refresh(urls, 24*time.Hour)
	// Building again takes memory and a second or so: only for a new copy.
	if p.lists.changed != before {
		p.reload()
	}
	return failed, err
}

// BlockedToday is how many lookups the filter blocked since midnight.
func (p *Protection) BlockedToday() int64 { return p.count.today(time.Now()) }

// Domains is how many domains the lists block.
func (p *Protection) Domains() int64 { return int64(p.bl.Load().Len()) }

// Categories is how many domains the lists block by category, as a JSON
// object (gomobile can't pass a map): {"Adult content": 812345, ...}.
func (p *Protection) Categories() string {
	b, err := json.Marshal(p.bl.Load().Categories())
	if err != nil {
		return "{}"
	}
	return string(b)
}

// ListsUpdated is when the oldest list was last downloaded, as Unix
// seconds; 0 if a list was never downloaded.
func (p *Protection) ListsUpdated() int64 {
	t := p.lists.oldest(append(listURLs(), filter.DefaultAllowlists...))
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// blockCount counts the lookups blocked today, kept on disk across restarts.
type blockCount struct {
	path string

	mu    sync.Mutex
	day   string // YYYY-MM-DD, local time
	n     int64
	dirty bool
}

func (c *blockCount) add(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d := now.Format(time.DateOnly); d != c.day {
		c.day, c.n = d, 0
	}
	c.n++
	c.dirty = true
}

func (c *blockCount) today(now time.Time) int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Format(time.DateOnly) != c.day {
		return 0
	}
	return c.n
}

func (c *blockCount) load() {
	b, err := os.ReadFile(c.path)
	if err != nil {
		return
	}
	day, n, ok := strings.Cut(strings.TrimSpace(string(b)), " ")
	if v, err := strconv.ParseInt(n, 10, 64); ok && err == nil {
		c.day, c.n = day, v
	}
}

func (c *blockCount) save() {
	c.mu.Lock()
	if !c.dirty {
		c.mu.Unlock()
		return
	}
	b := []byte(c.day + " " + strconv.FormatInt(c.n, 10) + "\n")
	c.dirty = false
	c.mu.Unlock()
	if err := os.WriteFile(c.path, b, 0o600); err != nil {
		log.Printf("protection: saving the count: %v", err)
	}
}

func (c *blockCount) saveEvery(ctx context.Context, d time.Duration) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.save()
		}
	}
}
