package filter

import (
	"net/netip"
	"strings"

	"github.com/miekg/dns"
)

// SiteCheck is what the resolver would do with a site on any ordinary
// device, for a parent who asks (GET /check/{domain}).
type SiteCheck struct {
	// Host is the name the rest is about: the one asked for, or its www.
	// name when only that is on a list.
	Host string `json:"host"`
	// Blocked: devices don't get an address for it, or can't reach it.
	Blocked bool `json:"blocked"`
	// Allowed: a list has it, but a parent allowed it on every device.
	Allowed bool `json:"allowed,omitempty"`
	// List and Category describe the list that has it (see ListInfo), and
	// Entry is the listed domain. Locked: no parent can allow it.
	List     string `json:"list,omitempty"`
	Category string `json:"category,omitempty"`
	Entry    string `json:"entry,omitempty"`
	Locked   bool   `json:"locked,omitempty"`
	// AddressBlocked: every address it has is in a blocked range, such as
	// a blocked country's. Allowing the site doesn't change that.
	AddressBlocked bool `json:"address_blocked,omitempty"`
	// SafeSearch: it's answered with its safe search or restricted version.
	SafeSearch bool `json:"safe_search,omitempty"`
	// NoAddress: no list has it, but the upstream resolver gives no address:
	// there's no such site, or the upstream's own family filter blocks it.
	NoAddress bool `json:"no_address,omitempty"`
	// Unknown: the upstream resolver didn't answer, so whether it has an
	// address isn't known.
	Unknown bool `json:"unknown,omitempty"`
	// Loading: the lists are still downloading after a start, so a site
	// that isn't blocked yet may be soon.
	Loading bool `json:"loading,omitempty"`
}

// Check reports what a lookup of name gets, without counting or reporting it
// as one. addrBlocked, if set, reports whether an address is blocked.
func (s *SafeSearch) Check(name string, addrBlocked func(netip.Addr) bool) SiteCheck {
	n := cleanDomain(name)
	c := SiteCheck{Host: n}
	if s.localNames[dns.Fqdn(n)] {
		return c // FLTR's own page
	}
	if s.blocklist != nil {
		names := []string{n}
		if !strings.HasPrefix(n, "www.") {
			names = append(names, "www."+n) // some lists have only that
		}
		for _, h := range names {
			list, entry, ok := s.blocklist.Source(h)
			if !ok {
				continue
			}
			li := DescribeList(list)
			c.Host, c.List, c.Category, c.Entry = h, li.Name, li.Category, entry
			c.Locked = s.blocklist.Locked(h)
			// No address: only what's allowed on every device counts.
			c.Allowed = !c.Locked && s.allowed != nil && s.allowed(netip.Addr{}, h)
			if !c.Allowed {
				c.Blocked = true
				return c
			}
			break
		}
	}

	lookup := dns.Fqdn(c.Host)
	if safe, ok := safeHost(c.Host); ok {
		c.SafeSearch, lookup = true, safe
	}
	addrs, answered := s.addresses(lookup)
	switch {
	case !answered:
		c.Unknown = true
	case len(addrs) == 0:
		c.NoAddress = true
	case addrBlocked != nil:
		c.AddressBlocked = true
		for _, a := range addrs {
			if !addrBlocked(a) {
				c.AddressBlocked = false
				break
			}
		}
		c.Blocked = c.AddressBlocked
	}
	return c
}

// addresses asks the upstream resolvers for name's IPv4 addresses, or its
// IPv6 ones if it has none and devices get those. A 0.0.0.0 or :: answer is
// how some resolvers say a site is blocked, so it isn't an address.
func (s *SafeSearch) addresses(name string) (addrs []netip.Addr, answered bool) {
	types := []uint16{dns.TypeA}
	if !s.blockIPv6.Load() {
		types = append(types, dns.TypeAAAA)
	}
	for _, t := range types {
		m := new(dns.Msg)
		m.SetQuestion(name, t)
		in, err := s.exchange(m)
		if err != nil || (in.Rcode != dns.RcodeSuccess && in.Rcode != dns.RcodeNameError) {
			return nil, false
		}
		for _, rr := range in.Answer {
			var a netip.Addr
			switch rr := rr.(type) {
			case *dns.A:
				a, _ = netip.AddrFromSlice(rr.A)
			case *dns.AAAA:
				a, _ = netip.AddrFromSlice(rr.AAAA)
			}
			if a = a.Unmap(); a.IsValid() && !a.IsUnspecified() {
				addrs = append(addrs, a)
			}
		}
		if len(addrs) > 0 {
			break
		}
	}
	return addrs, true
}
