package filter

import "net/netip"

// WellKnownNAT64 is the NAT64 well-known prefix (RFC 6052), which most ISPs
// and home routers that offer NAT64 use.
var WellKnownNAT64 = netip.MustParsePrefix("64:ff9b::/96")

// On an IPv6-only or IPv6-mostly network, a device reaches an IPv4-only
// server through NAT64: its CLAT or DNS64 puts the IPv4 address in the low
// 32 bits of a /96 prefix, and the packet that crosses FLTR goes to that
// IPv6 address. IPv4 blocklists then have to cover those addresses too, or
// a blocked IPv4 server is one CLAT away.

// nat64Addr returns ip (IPv4) as an address in the /96 prefix pfx.
func nat64Addr(pfx netip.Prefix, ip netip.Addr) netip.Addr {
	a := pfx.Addr().As16()
	v4 := ip.As4()
	copy(a[12:], v4[:])
	return netip.AddrFrom16(a)
}

// withNAT64 returns prefixes and, when pfx is valid, the IPv6 equivalent in
// pfx of every IPv4 prefix that isn't reserved (reserved IPv4 space is never
// reached through NAT64, and never blocked).
func withNAT64(prefixes []netip.Prefix, pfx netip.Prefix) []netip.Prefix {
	if !pfx.IsValid() {
		return prefixes
	}
	out := prefixes
	for _, p := range prefixes {
		v4, ok := prefix4(p)
		if !ok || IsReservedPrefix(v4) {
			continue
		}
		out = append(out, netip.PrefixFrom(nat64Addr(pfx, v4.Addr()), 96+v4.Bits()))
	}
	return out
}

// prefix4 returns p as an IPv4 prefix, masked: an IPv4 prefix as it is, and
// an IPv4-mapped IPv6 one (::ffff:192.0.2.0/120) with its length made an
// IPv4 one (/24). It reports false for any other prefix, or a mapped one too
// short to hold an IPv4 prefix.
func prefix4(p netip.Prefix) (netip.Prefix, bool) {
	a, bits := p.Addr(), p.Bits()
	if a.Is4In6() {
		a, bits = a.Unmap(), bits-96
	}
	if !a.Is4() || bits < 0 {
		return netip.Prefix{}, false
	}
	q, err := a.Prefix(bits)
	return q, err == nil
}

// addrsWithNAT64 returns ips and, when pfx is valid, the IPv6 equivalent in
// pfx of every IPv4 address.
func addrsWithNAT64(ips []netip.Addr, pfx netip.Prefix) []netip.Addr {
	if !pfx.IsValid() {
		return ips
	}
	out := ips
	for _, ip := range ips {
		if ip = ip.Unmap(); ip.Is4() {
			out = append(out, nat64Addr(pfx, ip))
		}
	}
	return out
}
