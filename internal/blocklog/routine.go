package blocklog

import "strings"

// routineHosts are the encrypted DNS (DoH and DoT) resolvers that browsers
// and phones try by themselves: Chrome and Android check whether the DNS
// server they were given has an encrypted twin, and Firefox and Chrome
// probe their defaults. FLTR blocks them, so devices keep using its DNS,
// but nobody asked for them: telling a parent about each try is noise.
// Subdomains count too (chrome.cloudflare-dns.com, mozilla.cloudflare-dns.com).
var routineHosts = []string{
	"dns.google", "dns.google.com", "8888.google",
	"cloudflare-dns.com", "one.one.one.one", "1dot1dot1dot1.cloudflare-dns.com",
	"doh.opendns.com", "dns.opendns.com", "use.opendns.com", "doh.familyshield.opendns.com",
	"dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net", "dns12.quad9.net",
}

// IsRoutine reports whether e is a routine block: a domain list blocking a
// lookup of one of the encrypted DNS resolvers devices try by themselves.
func IsRoutine(e Entry) bool {
	if e.Reason != ReasonBlocklist {
		return false
	}
	return RoutineHost(e.Host)
}

// RoutineHost reports whether host is one of the encrypted DNS resolvers
// devices try by themselves (see routineHosts), or a subdomain of one.
func RoutineHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	for _, r := range routineHosts {
		if h == r || strings.HasSuffix(h, "."+r) {
			return true
		}
	}
	return false
}
