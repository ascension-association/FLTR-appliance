package filter

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// SafeSearch is a DNS resolver that enforces search-engine and video safe
// search for the clients steered through this appliance. For the handful of
// sites that publish a "forced safe" endpoint it answers with a CNAME to that
// endpoint (and the endpoint's addresses); every other query is forwarded
// unchanged to the upstream resolver.
//
// This is the standard, provider-supported mechanism — the same records a
// school or a parental-control device hands out. It does not inspect, log, or
// alter any other traffic.
type SafeSearch struct {
	upstreams  []string // tried in order; later entries are failover
	client     *dns.Client
	blocklist  Lists // optional; nil disables domain blocking
	onBlock    func(Block)
	onLookup   func(Lookup)
	allowed    func(client netip.Addr, name string) bool
	locked     func(client netip.Addr, name string) (locked, ok bool)
	held       func(client netip.Addr) bool // waiting to sign in: everything answers with localAddr
	guest      func(client netip.Addr) bool // only the locked categories are blocked
	localNames map[string]bool              // e.g. "fltr.home.", answered with localAddr
	localAddr  func() netip.Addr
	blockIPv6  atomic.Bool // when true, answer AAAA with empty NODATA
	stripECH   bool        // when true, remove the ech param from HTTPS/SVCB answers

	mu    sync.RWMutex
	cache map[string]cacheEntry // safe-host -> addresses, briefly cached
}

// Lists is what SafeSearch blocks domains with: a Blocklist, or on a phone
// a CompactBlocklist.
type Lists interface {
	// Source reports whether qname is blocked, by which list, and the
	// listed domain that matched.
	Source(qname string) (source, entry string, ok bool)
	// Locked reports whether qname is on a locked list.
	Locked(qname string) bool
}

// SetBlocklist attaches a domain blocklist; matching names are sinkholed
// (answered NXDOMAIN) before any rewrite or forward.
func (s *SafeSearch) SetBlocklist(b *Blocklist) {
	if b == nil {
		s.blocklist = nil
		return
	}
	s.blocklist = b
}

// SetLists is SetBlocklist for any Lists.
func (s *SafeSearch) SetLists(l Lists) { s.blocklist = l }

// Block is a query the resolver sinkholed.
type Block struct {
	Client netip.Addr // who asked
	Name   string     // the name asked for, without the trailing dot
	List   string     // the list that blocks it (see Blocklist.Source)
	Entry  string     // the listed domain that matched: Name or a parent
	// Allowed: a parent allowed the name (see SetAllowed), so it was
	// answered after all; reported for the record.
	Allowed bool
}

// Lookup is a name the resolver answered, and the addresses it gave.
type Lookup struct {
	Client netip.Addr // who asked
	Name   string     // the name asked for, lower case, without the trailing dot
	Type   uint16     // dns.TypeA, dns.TypeAAAA, ...
	Addrs  []netip.Addr
}

// SetOnLookup sets a func called (on the query's goroutine, after the
// answer is sent) for each name answered from upstream or with its safe
// search endpoint: not for blocked, local or failed lookups.
func (s *SafeSearch) SetOnLookup(f func(Lookup)) { s.onLookup = f }

// lookedUp reports an answered lookup to onLookup.
func (s *SafeSearch) lookedUp(w dns.ResponseWriter, q dns.Question, answer []dns.RR) {
	if s.onLookup == nil {
		return
	}
	l := Lookup{
		Client: remoteAddr(w.RemoteAddr()),
		Name:   strings.TrimSuffix(strings.ToLower(q.Name), "."),
		Type:   q.Qtype,
	}
	for _, rr := range answer {
		var ip net.IP
		switch rr := rr.(type) {
		case *dns.A:
			ip = rr.A
		case *dns.AAAA:
			ip = rr.AAAA
		}
		if a, ok := netip.AddrFromSlice(ip); ok {
			l.Addrs = append(l.Addrs, a.Unmap())
		}
	}
	s.onLookup(l)
}

// SetOnBlock sets a func called (on the query's goroutine) for each
// sinkholed query, after the answer is sent, and for each query a list
// blocks but a parent allowed (Block.Allowed), before it is answered.
func (s *SafeSearch) SetOnBlock(f func(Block)) { s.onBlock = f }

// SetAllowed sets a func reporting whether client may look up name although
// a domain list blocks it (see DeviceAllows).
func (s *SafeSearch) SetAllowed(f func(client netip.Addr, name string) bool) { s.allowed = f }

// SetLocked sets a func reporting whether client is a locked device (see
// DeviceLocks), and if so whether it may look up name. A locked device's
// other lookups are blocked, reported with List SourceSmartHomeLock.
func (s *SafeSearch) SetLocked(f func(client netip.Addr, name string) (locked, ok bool)) {
	s.locked = f
}

// SetProfiles sets funcs reporting whether a client is held at FLTR's page
// (every name it looks up answers with the local address) or a guest (only
// the locked categories are blocked); see Profiles.
func (s *SafeSearch) SetProfiles(held, guest func(client netip.Addr) bool) {
	s.held, s.guest = held, guest
}

// SetLocalNames makes the resolver answer A queries for each of names
// (e.g. "my.fltr.us", "fltr.home", "fltr.local") with addr's address,
// for FLTR's page.
func (s *SafeSearch) SetLocalNames(names []string, addr func() netip.Addr) {
	s.localNames = map[string]bool{}
	for _, n := range names {
		if n = strings.TrimSpace(n); n != "" {
			s.localNames[dns.Fqdn(strings.ToLower(n))] = true
		}
	}
	s.localAddr = addr
}

// SetBlockIPv6 controls whether AAAA queries are answered with empty NODATA
// (true) so clients fall back to the filtered IPv4 path, or resolved normally
// (false).
func (s *SafeSearch) SetBlockIPv6(block bool) { s.blockIPv6.Store(block) }

type cacheEntry struct {
	msgs []dns.RR
	exp  time.Time
}

// NewSafeSearch returns a resolver forwarding non-safe-search queries to the
// given upstreams (each host:port, e.g. "4.150.168.57:53"), tried in order so
// the first is primary and the rest are failover. Empty entries are ignored.
func NewSafeSearch(upstreams ...string) *SafeSearch {
	var up []string
	for _, u := range upstreams {
		if strings.TrimSpace(u) != "" {
			up = append(up, u)
		}
	}
	return &SafeSearch{
		upstreams: up,
		client:    &dns.Client{Timeout: 4 * time.Second},
		cache:     make(map[string]cacheEntry),
		stripECH:  true, // block TLS 1.3 ECH by default (hides SNI from filtering)
	}
}

// SetAllowECH controls TLS 1.3 Encrypted Client Hello. When allow is false
// (the default) the resolver strips the ech parameter from HTTPS/SVCB answers,
// so clients fall back to a plaintext SNI the filter can see.
func (s *SafeSearch) SetAllowECH(allow bool) { s.stripECH = !allow }

// stripECHRecords removes any ECH SvcParam from HTTPS/SVCB records in rrs,
// modifying them in place. It returns the number of params removed.
func stripECHRecords(rrs []dns.RR) int {
	removed := 0
	for _, rr := range rrs {
		var params *[]dns.SVCBKeyValue
		switch x := rr.(type) {
		case *dns.HTTPS:
			params = &x.Value
		case *dns.SVCB:
			params = &x.Value
		default:
			continue
		}
		kept := (*params)[:0]
		for _, p := range *params {
			if p.Key() == dns.SVCB_ECHCONFIG {
				removed++
				continue
			}
			kept = append(kept, p)
		}
		*params = kept
	}
	return removed
}

// exchange sends m to each upstream in order, returning the first success.
func (s *SafeSearch) exchange(m *dns.Msg) (*dns.Msg, error) {
	var lastErr error
	for _, up := range s.upstreams {
		in, _, err := s.client.Exchange(m, up)
		if err == nil && in != nil {
			return in, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no upstream resolvers configured")
	}
	return nil, lastErr
}

// safeHost maps a queried name to its provider-published safe-search endpoint,
// or returns ("", false) if the name is not covered.
func safeHost(qname string) (string, bool) {
	n := strings.ToLower(strings.TrimSuffix(qname, "."))
	switch {
	// Google Search: www.google.<tld> and google.<tld> -> forcesafesearch.
	case n == "google.com" || n == "www.google.com" ||
		strings.HasPrefix(n, "www.google.") || isGoogleCCTLD(n):
		return "forcesafesearch.google.com.", true

	// YouTube -> Restricted Mode (strict).
	case n == "www.youtube.com" || n == "m.youtube.com" ||
		n == "youtube.com" || n == "youtubei.googleapis.com" ||
		n == "youtube.googleapis.com" || n == "www.youtube-nocookie.com":
		return "restrict.youtube.com.", true

	// Bing.
	case n == "bing.com" || n == "www.bing.com":
		return "strict.bing.com.", true

	// DuckDuckGo.
	case n == "duckduckgo.com" || n == "www.duckduckgo.com":
		return "safe.duckduckgo.com.", true
	}
	return "", false
}

// isGoogleCCTLD matches "google.<cctld>" / "www.google.<cctld>" forms like
// google.co.uk without enumerating every TLD.
func isGoogleCCTLD(n string) bool {
	n = strings.TrimPrefix(n, "www.")
	return strings.HasPrefix(n, "google.") && strings.Count(n, ".") <= 2
}

// ServeDNS answers one query, as the listeners Start opens do: for a
// resolver that gets queries another way, such as the Android app's VPN.
func (s *SafeSearch) ServeDNS(w dns.ResponseWriter, r *dns.Msg) { s.handler(w, r) }

func (s *SafeSearch) handler(w dns.ResponseWriter, r *dns.Msg) {
	if len(r.Question) == 0 {
		return
	}
	q := r.Question[0]

	if s.localNames[strings.ToLower(q.Name)] {
		s.answerLocal(w, r, q)
		return
	}
	if s.held != nil && s.held(remoteAddr(w.RemoteAddr())) {
		s.answerHeld(w, r, q)
		return
	}

	// Sinkhole blocked domains before anything else, unless a parent allowed
	// the name for this device (reported too, so the block log shows it).
	// A guest has only the locked categories blocked, and adult content
	// stays blocked whatever a parent allowed.
	if s.blocklist != nil {
		if list, entry, blocked := s.blocklist.Source(q.Name); blocked {
			client := remoteAddr(w.RemoteAddr())
			locked := s.blocklist.Locked(q.Name)
			guest := s.guest != nil && s.guest(client)
			b := Block{Client: client, Name: strings.TrimSuffix(strings.ToLower(q.Name), "."), List: list, Entry: entry}
			switch {
			case guest && !locked:
				// Not for a guest: answered as usual.
			case s.allowed != nil && !locked && s.allowed(client, q.Name):
				if s.onBlock != nil {
					b.Allowed = true
					s.onBlock(b)
				}
			default:
				resp := new(dns.Msg)
				resp.SetRcode(r, dns.RcodeNameError) // NXDOMAIN
				_ = w.WriteMsg(resp)
				if s.onBlock != nil {
					s.onBlock(b)
				}
				return
			}
		}
	}

	// A locked device (smart home gear) only reaches its usual sites.
	if s.locked != nil {
		client := remoteAddr(w.RemoteAddr())
		n := strings.TrimSuffix(strings.ToLower(q.Name), ".")
		if locked, ok := s.locked(client, n); locked && !ok && !strings.HasSuffix(n, ".arpa") && !strings.HasSuffix(n, ".local") {
			resp := new(dns.Msg)
			resp.SetRcode(r, dns.RcodeNameError) // NXDOMAIN
			_ = w.WriteMsg(resp)
			if s.onBlock != nil {
				s.onBlock(Block{Client: client, Name: n, List: SourceSmartHomeLock, Entry: n})
			}
			return
		}
	}

	// With IPv6 disabled, hand back empty NODATA for AAAA so clients use IPv4
	// (which stays on the filtered path) instead of routing around us over v6.
	if s.blockIPv6.Load() && q.Qtype == dns.TypeAAAA {
		resp := new(dns.Msg)
		resp.SetReply(r) // NOERROR, no answers => NODATA
		resp.RecursionAvailable = true
		_ = w.WriteMsg(resp)
		return
	}

	// Only rewrite address-style lookups; forward everything else.
	rewritable := q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA || q.Qtype == dns.TypeHTTPS
	if safe, ok := safeHost(q.Name); ok && rewritable {
		s.answerSafe(w, r, q, safe)
		return
	}
	s.forward(w, r)
}

// answerLocal answers the local name: its address for A, nothing (NODATA)
// for other types.
func (s *SafeSearch) answerLocal(w dns.ResponseWriter, r *dns.Msg, q dns.Question) {
	resp := new(dns.Msg)
	resp.SetReply(r)
	resp.Authoritative = true
	if addr := s.localAddr(); q.Qtype == dns.TypeA && addr.Is4() {
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IP(addr.AsSlice()),
		})
	}
	_ = w.WriteMsg(resp)
}

// answerHeld answers a device waiting to sign in: the local address for A,
// so whatever it opens lands on FLTR's page, and nothing for other types.
// Answers aren't cached, so the real ones come back as soon as it's in.
func (s *SafeSearch) answerHeld(w dns.ResponseWriter, r *dns.Msg, q dns.Question) {
	resp := new(dns.Msg)
	resp.SetReply(r)
	if s.localAddr != nil {
		if addr := s.localAddr(); q.Qtype == dns.TypeA && addr.Is4() {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0},
				A:   net.IP(addr.AsSlice()),
			})
		}
	}
	_ = w.WriteMsg(resp)
}

// answerSafe replies with a CNAME from the queried name to the safe endpoint,
// plus the endpoint's own records for the requested type.
func (s *SafeSearch) answerSafe(w dns.ResponseWriter, r *dns.Msg, q dns.Question, safe string) {
	resp := new(dns.Msg)
	resp.SetReply(r)
	resp.Authoritative = false
	resp.RecursionAvailable = true

	cname := &dns.CNAME{
		Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
		Target: safe,
	}
	resp.Answer = append(resp.Answer, cname)

	for _, rr := range s.resolveSafe(safe, q.Qtype) {
		resp.Answer = append(resp.Answer, rr)
	}
	if err := w.WriteMsg(resp); err != nil {
		log.Printf("dns: write safe reply for %s: %v", q.Name, err)
	}
	s.lookedUp(w, q, resp.Answer)
}

// resolveSafe looks up the safe endpoint's records (cached briefly).
func (s *SafeSearch) resolveSafe(safe string, qtype uint16) []dns.RR {
	key := fmt.Sprintf("%s/%d", safe, qtype)
	s.mu.RLock()
	if e, ok := s.cache[key]; ok && time.Now().Before(e.exp) {
		s.mu.RUnlock()
		return e.msgs
	}
	s.mu.RUnlock()

	m := new(dns.Msg)
	m.SetQuestion(safe, qtype)
	m.RecursionDesired = true
	in, err := s.exchange(m)
	if err != nil || in == nil {
		log.Printf("dns: upstream lookup of %s failed: %v", safe, err)
		return nil
	}
	if s.stripECH {
		stripECHRecords(in.Answer)
	}
	s.mu.Lock()
	s.cache[key] = cacheEntry{msgs: in.Answer, exp: time.Now().Add(60 * time.Second)}
	s.mu.Unlock()
	return in.Answer
}

// forward proxies a query to the upstream resolver unchanged.
func (s *SafeSearch) forward(w dns.ResponseWriter, r *dns.Msg) {
	in, err := s.exchange(r)
	if err != nil || in == nil {
		fail := new(dns.Msg)
		fail.SetRcode(r, dns.RcodeServerFailure)
		_ = w.WriteMsg(fail)
		return
	}
	if s.stripECH {
		stripECHRecords(in.Answer)
		stripECHRecords(in.Extra)
	}
	_ = w.WriteMsg(in)
	if len(r.Question) > 0 && in.Rcode == dns.RcodeSuccess {
		s.lookedUp(w, r.Question[0], in.Answer)
	}
}

// ListenAndServe starts UDP and TCP listeners on addr (e.g. ":53") and blocks
// until one of them fails.
func (s *SafeSearch) ListenAndServe(addr string) error {
	errc, err := s.Start(addr)
	if err != nil {
		return err
	}
	return <-errc
}

// Start starts UDP and TCP listeners on addr and returns once both are
// answering queries, so DNS can be redirected here without a gap. The channel
// then reports the first listener to fail.
func (s *SafeSearch) Start(addr string) (<-chan error, error) {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", s.handler)

	errc := make(chan error, 2)
	started := make(chan struct{}, 2)
	for _, network := range []string{"udp", "tcp"} {
		srv := &dns.Server{Addr: addr, Net: network, Handler: mux,
			NotifyStartedFunc: func() { started <- struct{}{} }}
		go func() { errc <- srv.ListenAndServe() }()
	}
	for n := 0; n < 2; {
		select {
		case <-started:
			n++
		case err := <-errc:
			return nil, err
		}
	}
	log.Printf("dns: safe-search resolver listening on %s (upstreams %v)", addr, s.upstreams)
	return errc, nil
}

func remoteAddr(a net.Addr) netip.Addr {
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ap.Addr().Unmap()
	}
	return netip.Addr{}
}
