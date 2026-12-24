package main

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
)

// A device cut off from the internet (at bedtime, out of time, paused) keeps
// sending packets by itself: phones check their connection and the time,
// keep a push channel open, look for updates, sync photos. Counting those as
// someone trying to go online woke parents up for nothing. So a try is only
// logged when the device also looked up several sites that aren't
// background services in the minutes before: what opening a browser or an
// app does, and a phone in a drawer doesn't.
const (
	// trySites is how many different sites (registrable domains, such as
	// youtube.com) a device must look up for its packets to count as a try.
	// Opening a web page or an app looks up its own site and a CDN or two;
	// a background check-in, one or two.
	trySites = 3
	// tryWindow is how far back lookups count. Lookups arrive once a minute
	// and apply runs once a minute, so this covers the minute before the
	// packets and the one they arrived in, with room to spare.
	tryWindow = 3 * time.Minute
	// maxTrySitesLogged is how many sites a logged try names.
	maxTrySitesLogged = 5
	// maxSitesPerDevice bounds what's kept per device address.
	maxSitesPerDevice = 200
)

// backgroundSuffixes are names devices look up by themselves, matched as the
// name or any subdomain: connectivity and captive portal checks, network
// time, push channels, OS and app store updates, certificate checks, cloud
// backup and sync. A person going online looks up other sites as well.
var backgroundSuffixes = []string{
	// Connectivity and captive portal checks.
	"connectivitycheck.gstatic.com", "connectivitycheck.android.com",
	"clients1.google.com", "clients3.google.com", "clients4.google.com",
	"captive.apple.com", "captive.g.aaplimg.com",
	"msftconnecttest.com", "msftncsi.com",
	"detectportal.firefox.com", "nmcheck.gnome.org", "connectivity-check.ubuntu.com", "network-test.debian.org",
	"ctest.cdn.nintendo.net", "conntest.nintendowifi.net",
	// Network time.
	"time.android.com", "time.apple.com", "time-ios.apple.com", "time-macos.apple.com",
	"time.windows.com", "time.google.com", "time.cloudflare.com", "time.nist.gov", "pool.ntp.org",
	// Push channels and app background services.
	"mtalk.google.com", "push.apple.com", "push.services.mozilla.com", "notify.windows.com",
	"fcm.googleapis.com", "android.googleapis.com", "play.googleapis.com",
	"firebaseinstallations.googleapis.com", "firebaselogging-pa.googleapis.com",
	"firebaseremoteconfig.googleapis.com", "firebase-settings.crashlytics.com",
	"crashlyticsreports-pa.googleapis.com", "app-measurement.com", "app-analytics-services.com",
	"googleapis.com", "gvt1.com", "gvt2.com", "gvt3.com", "update.googleapis.com", "safebrowsing.googleapis.com",
	// Apple updates, sign-in checks and iCloud sync.
	"mesu.apple.com", "swscan.apple.com", "swdist.apple.com", "swcdn.apple.com", "updates.cdn-apple.com",
	"gdmf.apple.com", "xp.apple.com", "gs.apple.com", "gsa.apple.com", "gsas.apple.com", "configuration.apple.com",
	"ocsp.apple.com", "ocsp2.apple.com", "valid.apple.com", "ppq.apple.com", "identity.apple.com",
	"icloud.com", "icloud-content.com", "apple-cloudkit.com", "apple-livephotoskit.com", "aaplimg.com",
	"mzstatic.com", "itunes.apple.com", "bag.itunes.apple.com", "init.itunes.apple.com",
	"weather-data.apple.com", "smoot.apple.com", "doh.dns.apple.com", "mask.icloud.com",
	// Microsoft updates, settings and telemetry.
	"windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com", "data.microsoft.com",
	"settings-win.data.microsoft.com", "login.live.com", "msedge.net", "wns.windows.com",
	// Other device makers' updates.
	"samsungdm.com", "samsungosp.com", "samsungcloud.com", "samsungqbe.com",
	"ota.googlezip.net", "fota.huawei.com", "update.miui.com",
	// Certificate revocation checks.
	"pki.goog", "lencr.org", "digicert.com", "sectigo.com", "globalsign.com", "entrust.net", "usertrust.com",
	// Phone calls over Wi-Fi, through the carrier: not time online.
	"pub.3gppnetwork.org", "epdg.epc.att.net", "vzwwo.com",
	// FLTR's own page.
	"fltr.us",
}

// backgroundPrefixes are first labels that mark a background name anywhere:
// certificate checks (ocsp.example.com, crl.example.com) and proxy
// discovery.
var backgroundPrefixes = []string{"ocsp.", "ocsp2.", "crl.", "crl3.", "crl4.", "wpad."}

// localSuffixes are names that never leave the home network.
var localSuffixes = []string{"local", "lan", "home", "home.arpa", "internal", "localdomain", "in-addr.arpa", "ip6.arpa"}

// backgroundName reports whether a device looks name up by itself, without
// anyone going online (see backgroundSuffixes).
func backgroundName(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if name == "" || !strings.Contains(name, ".") {
		return true // a single label: a local name
	}
	match := func(suffix string) bool { return name == suffix || strings.HasSuffix(name, "."+suffix) }
	for _, s := range localSuffixes {
		if match(s) {
			return true
		}
	}
	for _, p := range backgroundPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	// Google's push channel has numbered twins: alt1-mtalk.google.com.
	if strings.HasSuffix(name, "-mtalk.google.com") {
		return true
	}
	if blocklog.RoutineHost(name) {
		return true
	}
	return slices.ContainsFunc(backgroundSuffixes, match)
}

// siteSeen is a site a device looked up, and when last.
type siteSeen struct {
	n  int
	at time.Time
}

// lookedUp notes the names client looked up (from the resolver's
// once-a-minute report), but only the sites that aren't background
// services, for tries.
func (b *bedtimes) lookedUp(client netip.Addr, names map[string]int, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sawDNS = true
	sites := b.sites[client]
	for name, n := range names {
		if backgroundName(name) {
			continue
		}
		site := siteOf(name)
		if _, known := sites[site]; !known && len(sites) >= maxSitesPerDevice {
			continue
		}
		if sites == nil {
			sites = map[string]siteSeen{}
			b.sites[client] = sites
		}
		s := sites[site]
		s.n += max(n, 1) // a name looked up for IPv6 only counts once
		s.at = now
		sites[site] = s
	}
}

// forget drops sites looked up longer than tryWindow ago. b.mu is held.
func (b *bedtimes) forget(now time.Time) {
	for client, sites := range b.sites {
		for site, s := range sites {
			if now.Sub(s.at) > tryWindow {
				delete(sites, site)
			}
		}
		if len(sites) == 0 {
			delete(b.sites, client)
		}
	}
}

// triedSites returns the sites the device with MAC address mac looked up in
// the last tryWindow over any of its addresses, most looked up first, and
// whether they make its packets a try by someone (see trySites). Until the
// resolver has reported any lookups (FLTR doesn't answer the home's DNS),
// every try counts, as there's nothing to tell them apart by. b.mu is held.
func (b *bedtimes) triedSites(mac string, neighbors map[netip.Addr]string, now time.Time) ([]string, bool) {
	total := map[string]int{}
	for ip, hw := range neighbors {
		if hw != mac {
			continue
		}
		for site, s := range b.sites[ip] {
			if now.Sub(s.at) <= tryWindow {
				total[site] += s.n
			}
		}
	}
	sites := make([]string, 0, len(total))
	for site := range total {
		sites = append(sites, site)
	}
	slices.SortFunc(sites, func(x, y string) int {
		return cmp.Or(cmp.Compare(total[y], total[x]), strings.Compare(x, y))
	})
	tried := !b.sawDNS || len(sites) >= trySites
	return sites[:min(len(sites), maxTrySitesLogged)], tried
}
