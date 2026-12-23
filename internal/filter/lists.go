package filter

import (
	"net/url"
	"strings"
)

// ListInfo describes a blocklist for people: a name and the kind of thing it
// blocks.
type ListInfo struct {
	Name     string // e.g. "HaGeZi Gambling"
	Category string // e.g. "Gambling"; "" if unknown
	// Quiet lists (ads, trackers, device telemetry) block constantly in the
	// background, mostly without anyone noticing, so their blocks aren't
	// reported one by one.
	Quiet bool
}

// Locked reports whether no parent can allow the list's domains: adult
// content, malware, phishing, spyware, filter bypasses, VPNs and FLTR's
// test page stay blocked whatever is allowed from the app or FLTR's page.
func (li ListInfo) Locked() bool { return LockedCategory(li.Category) }

// lockedCategories are the list categories no allow covers: there's no good
// reason to unblock them for a child, and allowing a bypass or VPN would
// undo FLTR altogether. FLTR's test page is there to be blocked.
var lockedCategories = map[string]bool{
	categoryAdultContent: true,
	"Malware":            true,
	"Phishing":           true,
	"Spyware":            true,
	"Filter bypass":      true,
	categoryVPN:          true,
	categoryTestPage:     true,
}

// LockedCategory reports whether a list category is locked (see
// ListInfo.Locked).
func LockedCategory(category string) bool { return lockedCategories[category] }

// OISD's ads, trackers and malware list comes in two sizes: Big, the
// default, blocks ads, phishing, malvertising, malware, spyware,
// ransomware, cryptojacking and tracking; Small, basic ads mostly. Parents
// can choose Small in the app (settings.OISDSmall).
const (
	OISDSmall = "https://small.oisd.nl/"
	OISDBig   = "https://big.oisd.nl/"
)

// listFallback: a list to load instead when one can't be fetched, so a
// home still gets OISD Small rather than nothing when OISD Big is down.
var listFallback = map[string]string{OISDBig: OISDSmall}

const (
	hagezi      = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/"
	shadow      = "https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/"
	certPolska  = "https://hole.cert.pl/domains/v2/domains.txt"
	stalkerware = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/hosts"
)

// NoSafeSearchBlocklist is HaGeZi No Safe Search: search engines that don't
// enforce safe search. Network protection always blocks them, on top of
// the configured (or default) lists, so safe search can't be avoided by
// switching engines.
const NoSafeSearchBlocklist = hagezi + "nosafesearch-onlydomains.txt"

// Names of the individually listed domain sources (DomainSource.Name).
const (
	SourceBuiltinBlock   = "built-in block domains"
	SourceUserBlock      = "-block"
	SourceBypass         = "built-in bypass domains (-block-encrypted-dns)"
	SourceVPNDomains     = "VPN tool domains (-block-vpn)"
	SourceForceBlock     = "built-in force-block domains"
	SourceForceTracking  = "built-in force-block tracking domains"
	SourceSmartHomeLock  = "smart home lock"
	SourceTestPage       = "FLTR test page"
	categoryVPN          = "VPNs & proxies"
	categoryTelemetry    = "Device tracking"
	categoryAdultContent = "Adult content"
	categoryTestPage     = "FLTR test page"
)

var listInfo = map[string]ListInfo{
	OISDSmall:                              {"OISD", "Ads, trackers & malware", true},
	OISDBig:                                {"OISD Big", "Ads, trackers & malware", true},
	"https://nsfw.oisd.nl/":                {"OISD NSFW", categoryAdultContent, false},
	hagezi + "anti.piracy-onlydomains.txt": {"HaGeZi Anti-Piracy", "Piracy", false},
	hagezi + "gambling-onlydomains.txt":    {"HaGeZi Gambling", "Gambling", false},
	hagezi + "nsfw-onlydomains.txt":        {"HaGeZi NSFW", categoryAdultContent, false},
	"https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-only/hosts": {"StevenBlack Fake News", "Fake news", false},
	hagezi + "native.amazon-onlydomains.txt":                                                    {"HaGeZi Amazon tracking", categoryTelemetry, true},
	hagezi + "native.apple-onlydomains.txt":                                                     {"HaGeZi Apple tracking", categoryTelemetry, true},
	hagezi + "native.huawei-onlydomains.txt":                                                    {"HaGeZi Huawei tracking", categoryTelemetry, true},
	hagezi + "native.winoffice-onlydomains.txt":                                                 {"HaGeZi Windows & Office tracking", categoryTelemetry, true},
	hagezi + "native.samsung-onlydomains.txt":                                                   {"HaGeZi Samsung tracking", categoryTelemetry, true},
	hagezi + "native.tiktok-onlydomains.txt":                                                    {"HaGeZi TikTok tracking", categoryTelemetry, true},
	hagezi + "native.lgwebos-onlydomains.txt":                                                   {"HaGeZi LG TV tracking", categoryTelemetry, true},
	hagezi + "native.roku-onlydomains.txt":                                                      {"HaGeZi Roku tracking", categoryTelemetry, true},
	hagezi + "native.vivo-onlydomains.txt":                                                      {"HaGeZi Vivo tracking", categoryTelemetry, true},
	hagezi + "native.oppo-realme-onlydomains.txt":                                               {"HaGeZi Oppo & Realme tracking", categoryTelemetry, true},
	hagezi + "native.xiaomi-onlydomains.txt":                                                    {"HaGeZi Xiaomi tracking", categoryTelemetry, true},
	hagezi + "popupads-onlydomains.txt":                                                         {"HaGeZi Pop-Up Ads", "Pop-up ads", true},
	hagezi + "fake-onlydomains.txt":                                                             {"HaGeZi Fake", "Scams & fake shops", false},
	hagezi + "tif.medium-onlydomains.txt":                                                       {"HaGeZi Threat Intelligence", "Malware", false},
	certPolska:                                                                                  {"CERT Polska", "Phishing", false},
	stalkerware:                                                                                 {"Echap Stalkerware", "Spyware", false},
	NoSafeSearchBlocklist:                                                                       {"HaGeZi No Safe Search", "Filter bypass", false},
	shadow + "Gambling":                                                                         {"ShadowWhisperer Gambling", "Gambling", false},
	shadow + "Malware":                                                                          {"ShadowWhisperer Malware", "Malware", false},
	shadow + "Remote":                                                                           {"ShadowWhisperer Remote", "Remote-control tools", false},
	shadow + "Risk":                                                                             {"ShadowWhisperer Risk", "Risky sites", false},
	shadow + "Scam":                                                                             {"ShadowWhisperer Scam", "Scams & fake shops", false},
	shadow + "Shock":                                                                            {"ShadowWhisperer Shock", "Shock & gore", false},
	shadow + "Typo":                                                                             {"ShadowWhisperer Typo", "Look-alike sites", false},
	hagezi + "doh-vpn-proxy-bypass-onlydomains.txt":                                             {"HaGeZi VPN & Proxy Bypass", categoryVPN, false},
	shadow + "Tunnels":                                                                          {"ShadowWhisperer Tunnels", categoryVPN, false},
	shadow + "Wild_Tunnel":                                                                      {"ShadowWhisperer Wild Tunnel", categoryVPN, false},

	SourceBuiltinBlock:  {"FLTR's own list", "Custom", false},
	SourceUserBlock:     {"Your blocked sites", "Blocked by you", false},
	SourceBypass:        {"FLTR's own list", "Filter bypass", false},
	SourceVPNDomains:    {"FLTR's own list", categoryVPN, false},
	SourceForceBlock:    {"FLTR's own list", categoryVPN, false},
	SourceForceTracking: {"FLTR's own list", categoryTelemetry, true},
	SourceSmartHomeLock: {"Smart home lock", "Not its usual sites", false},
	SourceTestPage:      {"FLTR's own list", categoryTestPage, false},
}

// DescribeList describes a blocklist by its URL or source name. A list FLTR
// doesn't know is named after its URL, without a category.
func DescribeList(source string) ListInfo {
	if li, ok := listInfo[source]; ok {
		return li
	}
	if c, ok := strings.CutPrefix(source, testSourcePrefix); ok {
		return ListInfo{Name: "FLTR's test sites", Category: c}
	}
	name := source
	if u, err := url.Parse(source); err == nil && u.Host != "" {
		name = strings.TrimSuffix(u.Host+u.Path, "/")
	}
	return ListInfo{Name: name}
}
