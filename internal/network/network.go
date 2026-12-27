// Package network is FLTR's network protection, which enforces
// parental-control network rules on your own LAN without replacing your
// existing router. It runs as "fltr network", started by fltr (see
// Supervisor).
//
// It keeps your router as the DHCP server and gateway, and uses targeted ARP
// steering to pull selected client devices' traffic through this host, which
// forwards it on to the real gateway. Because forwarding stays on, managed
// devices keep full connectivity; the point is to put a filtering choke point
// in the path, not to disrupt the network.
//
// Only operate this on a network you own and administer, against devices you
// are responsible for (e.g. your household's). It is not a tool for use on
// networks or devices that are not yours.
//
// Usage:
//
//	fltr network -i eth0 -gw 192.168.1.1 -targets 192.168.1.50,192.168.1.51
package network

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/dnssteer"
	"github.com/ascension-association/FLTR-appliance/internal/filter"
	"github.com/ascension-association/FLTR-appliance/internal/netinfo"
	"github.com/ascension-association/FLTR-appliance/internal/ra"
	"github.com/ascension-association/FLTR-appliance/internal/steer"
)

// Main runs network protection with the given command-line arguments. It exits the
// process on fatal errors.
func Main(args []string) {
	flag := flag.NewFlagSet("fltr network", flag.ExitOnError)
	supervised := flag.Bool("supervised", false, "started by fltr: log to the control socket instead of stderr")
	iface := flag.String("i", "eth0", "LAN interface")
	gw := flag.String("gw", "auto", `existing gateway/router IP, or "auto" to detect the default route`)
	targetsCSV := flag.String("targets", "all", `comma-separated client IPs to manage, or "all" to steer every LAN host, including ones that join later`)
	steerOn := flag.Bool("steer", true, "steer clients' traffic through this host with targeted ARP; false in bridge mode, where it already crosses the appliance (DNS and IP blocking still apply)")
	excludeCSV := flag.String("exclude", "", "comma-separated IP or MAC addresses of devices never steered, such as Wi-Fi extenders and access points or another router or filter (added to the app's list in -settings-file); they aren't protected")
	rescan := flag.Duration("rescan", 10*time.Minute, `with -targets=all, how often to scan the LAN for hosts that joined without being noticed (0 disables; new hosts are also picked up as they announce themselves)`)
	dnsAddr := flag.String("dns", ":53", `address for the safe-search DNS resolver, or "" to disable`)
	// Default to Safe Surfer's family-filtering resolvers (safesurfer.io).
	upstream1 := flag.String("upstream", "4.150.168.57", "primary upstream DNS server (IPv4, :53 assumed if no port)")
	upstream2 := flag.String("upstream2", "104.197.28.121", "secondary/failover upstream DNS server (IPv4, :53 assumed if no port)")
	blocklistsCSV := flag.String("blocklists", "", "comma-separated blocklist URLs for DNS sinkholing (default: OISD Big + OISD NSFW + HaGeZi Anti-Piracy + HaGeZi Gambling + HaGeZi NSFW + StevenBlack Fake News + HaGeZi Native Trackers + HaGeZi Pop-Up Ads + HaGeZi Fake + HaGeZi Threat Intelligence Medium + CERT Polska + Echap Stalkerware + ShadowWhisperer Gambling/Malware/Remote/Risk/Scam/Shock/Typo)")
	blockCSV := flag.String("block", "", "comma-separated domains to always sinkhole (added to the built-in defaults)")
	allowlistsCSV := flag.String("allowlists", "", "comma-separated allowlist URLs; listed domains are never sinkholed (default: ShadowWhisperer Whitelist + BadBlock captive/certs/time/push/safe-browsing/captcha; \"none\" disables)")
	allowCSV := flag.String("allow", "", "comma-separated domains to never sinkhole (allowlist; added to the built-in defaults)")
	blockNFT := flag.Bool("block-nft", false, "install nftables named sets (blocked_v4/blocked_v6) and a forward-path drop rule")
	allowIPsCSV := flag.String("allow-ips", "", "comma-separated IPs never blocked by the IP range lists (added to the built-in defaults)")
	blockIPsCSV := flag.String("block-ips", "", "comma-separated IPs to seed into the nftables block sets (implies -block-nft)")
	ipBlocklistsCSV := flag.String("ip-blocklists", "", "comma-separated CIDR blocklist URLs (gz ok) for nftables range blocking (default: DoH + malicious-source lists; \"none\" disables)")
	blockCountries := flag.Bool("block-countries", true, "block forwarded traffic to IP ranges of the full/partial U.S. entry-suspension countries (CRS IN12631; uses nftables)")
	ipv6 := ipv6Flag("auto")
	flag.Var(&ipv6, "ipv6", `IPv6: "auto" allows it in bridge mode (-steer=false), where it crosses this appliance and is filtered like IPv4, and blocks it when steering, where it would go around this appliance; true or false to force`)
	steer6 := flag.Bool("steer6", true, "when steering, steer IPv6 too (on by default; -steer6=false turns it off): advertise this host as the devices' preferred IPv6 router, drop ICMPv6 redirects, and masquerade forwarded IPv6 so replies come back here (see package ra); devices then can't take incoming IPv6 connections")
	steer6Exempt := flag.String("steer6-exempt", "", "with -steer6, comma-separated MAC addresses of devices whose IPv6 isn't masqueraded, so they can take incoming connections (such as a NAS or game console); their outgoing TCP over IPv6 is then not filtered")
	allowECH := flag.Bool("ech", false, "allow TLS 1.3 Encrypted Client Hello (blocked by default; it hides SNI from filtering)")
	blockEncDNS := flag.Bool("block-encrypted-dns", true, "block DoT/DoQ (port 853), known DoH endpoints, and Tor relay ports (9001/9030) so clients can't bypass filtering (uses nftables)")
	anonList := flag.String("anon-list", "", `with -block-vpn, a large IPv4 list of anonymous proxies and VPN servers, kept in memory instead of nftables: connections to its servers are checked every minute, and those reached without a DNS lookup and carrying real traffic are blocked (default: FireHOL Anonymous; "none" disables)`)
	blockVPN := flag.Bool("block-vpn", true, "block VPNs: WireGuard handshakes on any UDP port, default VPN/mesh protocol ports, VPN provider/tool domains, and commercial VPN server IP ranges (uses nftables)")
	redirectDNS := flag.Bool("redirect-dns", true, "transparently redirect steered clients' port-53 DNS to this resolver (requires the resolver on :53; uses nftables)")
	refresh := flag.Duration("refresh", 12*time.Hour, "how often to re-fetch domain and IP blocklists (0 disables)")
	profileFile := flag.String("profile-file", "", "JSON file of devices held at FLTR's page to sign in, and guests (written by fltr's app API; reread when it changes)")
	clientsFile := flag.String("clients-file", "", "with -targets=all, JSON file remembering the clients steered, so a restart steers them again at once, even those that don't answer the scan (e.g. sleeping phones)")
	lockFile := flag.String("lock-file", "", "JSON file of devices limited to the sites they usually use, smart home gear (written by fltr's app API; reread when it changes)")
	allowFile := flag.String("allow-file", "", "JSON file of domains a parent allowed for some devices (written by fltr's app API; reread when it changes)")
	settingsFile := flag.String("settings-file", "", "fltr's settings file (written by its app API), for the app's settings network protection applies: allow_ipv6, without which IPv6 is blocked on the home network (reread when it changes)")
	localName := flag.String("local-name", "", `answer these comma-separated names (e.g. "my.fltr.us,fltr.home") with this host's address, for FLTR's page`)
	checkCSV := flag.String("check", "", "comma-separated domains or IPs: report whether the configured lists block each one and which lists include it, then exit (no steering)")
	flag.Parse(args)
	// IPv6 steering makes IPv6 cross this appliance when steering, as it does in
	// bridge mode, so -ipv6=auto allows it then too.
	steerIPv6 := *steerOn && *steer6
	allowIPv6 := ipv6.allowed(*steerOn && !steerIPv6)
	if steerIPv6 && !allowIPv6 {
		log.Print("-steer6 ignored: -ipv6=false blocks IPv6")
		steerIPv6 = false
	}
	var upstreams []string
	for _, u := range []string{*upstream1, *upstream2} {
		if u != "" {
			upstreams = append(upstreams, withDNSPort(u))
		}
	}
	useUpstreamWhenNoNameservers("/etc/resolv.conf", upstreams)

	// The DNS redirect requires the resolver to be listening on port 53.
	dnsOn53 := false
	if *dnsAddr != "" {
		if _, p, err := net.SplitHostPort(*dnsAddr); err == nil && p == "53" {
			dnsOn53 = true
		}
	}
	doRedirectDNS := *redirectDNS && dnsOn53

	// CIDR range lists: -ip-blocklists (the defaults when empty, nothing when
	// "none"), plus the VPN server ranges and suspended-country ranges unless
	// -block-vpn=false / -block-countries=false.
	var ipURLs []string // kept for periodic refresh
	switch v := strings.TrimSpace(*ipBlocklistsCSV); {
	case strings.EqualFold(v, "none"):
	case v == "":
		ipURLs = append(ipURLs, filter.DefaultIPBlocklists...)
	default:
		for _, u := range strings.Split(v, ",") {
			if u = strings.TrimSpace(u); u != "" {
				ipURLs = append(ipURLs, u)
			}
		}
	}
	if allowIPv6 && strings.TrimSpace(*ipBlocklistsCSV) == "" {
		ipURLs = append(ipURLs, filter.DefaultIPv6Blocklists...)
	}
	if *blockVPN {
		ipURLs = append(ipURLs, filter.VPNIPBlocklists...)
		if allowIPv6 {
			ipURLs = append(ipURLs, filter.VPNIPv6Blocklists...)
		}
	}
	if *blockCountries {
		ipURLs = append(ipURLs, filter.CountryBlocklistURLs(filter.SuspendedCountries, allowIPv6)...)
	}
	ipBlockEnabled := len(ipURLs) > 0
	var seedIPs []netip.Addr
	for _, s := range strings.Split(*blockIPsCSV, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		ip, err := netip.ParseAddr(s)
		if err != nil {
			log.Fatalf("invalid -block-ips entry %q", s)
		}
		seedIPs = append(seedIPs, ip)
	}

	// IP allowlist (never blocked by the range lists): built-in defaults plus
	// -allow-ips entries.
	allowIPs := append([]netip.Addr(nil), filter.DefaultAllowIPs...)
	for _, s := range strings.Split(*allowIPsCSV, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		ip, err := netip.ParseAddr(s)
		if err != nil {
			log.Fatalf("invalid -allow-ips entry %q", s)
		}
		allowIPs = append(allowIPs, ip)
	}

	// DNS domain blocklist (OISD Big + NSFW + HaGeZi Anti-Piracy + Gambling + NSFW + StevenBlack Fake News + HaGeZi Native Trackers + HaGeZi Pop-Up Ads + HaGeZi Fake + HaGeZi Threat Intelligence Medium + CERT Polska + Echap Stalkerware + ShadowWhisperer Gambling/Malware/Remote/Risk/Scam/Shock/Typo by default).
	var dnsURLs []string
	for _, u := range strings.Split(*blocklistsCSV, ",") {
		if u = strings.TrimSpace(u); u != "" {
			dnsURLs = append(dnsURLs, u)
		}
	}
	// Individually blocked domains (built-in defaults plus -block entries),
	// kept across refreshes.
	domainSources := []filter.DomainSource{{Name: filter.SourceBuiltinBlock, Domains: filter.DefaultBlockDomains}}
	var userBlock []string
	for _, d := range strings.Split(*blockCSV, ",") {
		if d = strings.TrimSpace(d); d != "" {
			userBlock = append(userBlock, d)
		}
	}
	domainSources = append(domainSources, filter.DomainSource{Name: filter.SourceUserBlock, Domains: userBlock})
	if *blockEncDNS {
		// Sinkhole bypass bootstrap domains (Firefox DoH canary, Brave Tor,
		// Oblivious DoH, Tor Project).
		domainSources = append(domainSources, filter.DomainSource{Name: filter.SourceBypass, Domains: filter.DefaultBypassDomains})
	}
	if *blockVPN {
		// VPN provider/tool domains: the bypass list on top of the configured
		// (or default) domain lists, plus individual domains.
		if len(dnsURLs) == 0 {
			dnsURLs = append(dnsURLs, filter.DefaultBlocklists...)
		}
		dnsURLs = append(dnsURLs, filter.VPNDomainBlocklists...)
		domainSources = append(domainSources, filter.DomainSource{Name: filter.SourceVPNDomains, Domains: slices.Concat(filter.VPNDomains, filter.OperaDomains)})
	}
	// Search engines without safe search, always: on top of the configured
	// (or default) lists, so safe search can't be avoided by switching
	// engines.
	if len(dnsURLs) == 0 {
		dnsURLs = append(dnsURLs, filter.DefaultBlocklists...)
	}
	dnsURLs = append(dnsURLs, filter.NoSafeSearchBlocklist)
	// The app's OISD setting: Big in place of Small, read before the first
	// load so a home that chose Big never starts with Small.
	oisd := &oisdSwitch{path: *settingsFile, base: dnsURLs}
	oisd.read()
	dnsURLs = oisd.urls()
	// Test sites, blocked as the categories the lists cover.
	domainSources = append(domainSources, filter.TestSources(dnsURLs)...)
	// Force-blocked domains win over the allowlists; Blocklist keeps them
	// across reloads itself.
	domainSources = append(domainSources,
		filter.DomainSource{Name: filter.SourceForceBlock, Domains: filter.DefaultForceBlockDomains, Force: true},
		filter.DomainSource{Name: filter.SourceForceTracking, Domains: filter.DefaultForceBlockTracking, Force: true},
		filter.TestPageSource())
	// Allowlist (never sinkholed): -allowlists (the defaults when empty,
	// nothing when "none"), plus the built-in defaults and -allow entries.
	var allowURLs []string
	switch v := strings.TrimSpace(*allowlistsCSV); {
	case strings.EqualFold(v, "none"):
	case v == "":
		allowURLs = append(allowURLs, filter.DefaultAllowlists...)
	default:
		for _, u := range strings.Split(v, ",") {
			if u = strings.TrimSpace(u); u != "" {
				allowURLs = append(allowURLs, u)
			}
		}
	}
	var userAllow []string
	for _, d := range strings.Split(*allowCSV, ",") {
		if d = strings.TrimSpace(d); d != "" {
			userAllow = append(userAllow, d)
		}
	}
	allowSources := []filter.DomainSource{
		{Name: "built-in allowlist", Domains: filter.DefaultAllowDomains},
		{Name: "-allow", Domains: userAllow},
	}
	allow := append(append([]string(nil), filter.DefaultAllowDomains...), userAllow...)

	if *checkCSV != "" {
		var checkDNSURLs []string
		if *dnsAddr != "" {
			checkDNSURLs = dnsURLs
			if len(checkDNSURLs) == 0 {
				checkDNSURLs = filter.DefaultBlocklists
			}
		} else {
			domainSources = nil
		}
		ipSources := []filter.IPSource{{Name: "-block-ips", Addrs: seedIPs}}
		if *blockEncDNS {
			ipSources = append(ipSources, filter.IPSource{Name: "DoH endpoints, port 443 only (-block-encrypted-dns)", Addrs: filter.DefaultDoHEndpoints})
		}
		if *blockVPN {
			ipSources = append(ipSources, filter.IPSource{Name: "Opera's servers (-block-vpn)", Ranges: filter.OperaRanges})
		}
		log.Print("check: fetching lists...")
		c := filter.NewChecker(filter.CheckerConfig{
			DomainURLs:    checkDNSURLs,
			DomainSources: domainSources,
			AllowURLs:     allowURLs,
			AllowSources:  allowSources,
			IPURLs:        ipURLs,
			IPSources:     ipSources,
			AllowIPs:      allowIPs,
		})
		runCheck(*checkCSV, c, *dnsAddr != "", allowIPv6)
		return
	}

	// Only one network protection process may steer the LAN. The control socket enforces that
	// and lets fltr stop this one and read its log.
	ctl, err := Listen(SocketName)
	if errors.Is(err, ErrRunning) {
		log.Print("network protection is already running")
		os.Exit(ExitRunning)
	}
	if err != nil {
		log.Fatalf("control socket: %v", err)
	}
	if *supervised {
		log.SetOutput(ctl)
		// Let fltr attach first, so it sees errors from startup.
		select {
		case <-ctl.Attached():
		case <-time.After(5 * time.Second):
		}
	}
	// Until steering starts, nothing needs restoring: a stop request just
	// exits. After that, it stops steering and restores ARP caches.
	var steering atomic.Bool
	stop := make(chan struct{})
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		select {
		case <-sig:
		case <-ctl.Stopping():
		}
		if !steering.Load() {
			log.Print("stopping")
			os.Exit(0)
		}
		log.Print("stopping, restoring ARP caches...")
		close(stop)
	}()

	// What network protection tells fltr about the home network; run by
	// hand, the log says it.
	report := func(e NetEvent) {
		if *supervised {
			writeNetEvent(ctl, e)
		}
	}
	flagExclude, err := steer.ParseExclusions(*excludeCSV)
	if err != nil {
		log.Fatalf("-exclude: %v", err)
	}

	var gwIP netip.Addr
	var targets []netip.Addr
	var discovered []steer.Target
	var tooLarge *steer.TooLargeError
	all := strings.TrimSpace(*targetsCSV) == "all"
	if *steerOn {
		gwIP, targets, discovered, tooLarge = prepareSteering(*iface, *gw, *targetsCSV, all)
		if tooLarge != nil {
			log.Printf("steer: %v; steering only the devices that announce themselves or were steered before", tooLarge)
			report(NetEvent{Kind: EventLargeNetwork, Subnet: tooLarge.Prefix.Masked().String(), Hosts: tooLarge.Hosts})
		}
		if steerIPv6 {
			if err := filter.EnableIPv6Forwarding(*iface); err != nil {
				log.Fatalf("%v; refusing to steer IPv6 (would black-hole it)", err)
			}
			log.Print("ipv6 forwarding enabled")
		}
	} else {
		log.Printf("not steering: in bridge mode, the LAN's traffic already crosses %s", *iface)
	}

	// IPv6 (see -ipv6): when steering, it's blocked, since ARP steering only
	// brings IPv4 here and IPv6 would go around the filters, unless -steer6
	// brings it here too. Disabling it on the host now also covers the DNS
	// resolver and nft rules configured below. In bridge mode it crosses the
	// appliance and is filtered like IPv4.
	switch {
	case steerIPv6:
		log.Print("ipv6: steered through this host and filtered like IPv4 (-steer6)")
	case allowIPv6:
		log.Print("ipv6: allowed and filtered like IPv4 (-ipv6=" + ipv6.String() + ")")
	default:
		if err := filter.DisableIPv6OnHost(*iface); err != nil {
			log.Printf("ipv6: %v (continuing; DNS AAAA stripping still applies)", err)
		} else {
			log.Print("ipv6: disabled on appliance")
		}
	}

	// nftables IP blocking (named sets + forward drop rule). Encrypted-DNS
	// blocking and IPv6 forward-drop also need these rules, so enable nft when
	// any of them is requested.
	needNFT := *blockNFT || *blockIPsCSV != "" || *blockEncDNS || *blockVPN || ipBlockEnabled || doRedirectDNS || steerIPv6 || *settingsFile != ""
	var blocker *filter.IPBlocker
	if needNFT {
		var err error
		blocker, err = filter.NewIPBlocker("fltr_network")
		if err != nil {
			log.Fatalf("nft block: %v", err)
		}
		if allowIPv6 {
			// IPv6-only devices reach IPv4 servers through NAT64: block
			// those servers there too.
			blocker.SetNAT64(filter.WellKnownNAT64)
		}
		if steerIPv6 {
			var exempt []net.HardwareAddr
			for _, s := range strings.Split(*steer6Exempt, ",") {
				if s = strings.TrimSpace(s); s == "" {
					continue
				}
				m, err := net.ParseMAC(s)
				if err != nil {
					log.Fatalf("-steer6-exempt: %v", err)
				}
				exempt = append(exempt, m)
			}
			if err := blocker.SteerIPv6(*iface, exempt); err != nil {
				log.Fatalf("nft: %v", err)
			}
			log.Printf("nft: ICMPv6 redirects dropped, forwarded IPv6 masqueraded (%d device(s) exempt)", len(exempt))
		}
		if len(seedIPs) > 0 {
			if err := blocker.AddIPs(seedIPs); err != nil {
				log.Fatalf("seed block set: %v", err)
			}
			log.Printf("nft: seeded %d blocked IP(s)", len(seedIPs))
		}
		if !allowIPv6 {
			if err := blocker.DropForwardedIPv6(); err != nil {
				log.Fatalf("nft ipv6 drop: %v", err)
			}
		}
		if *blockEncDNS {
			if err := blocker.BlockDoT(); err != nil {
				log.Fatalf("nft block DoT: %v", err)
			}
			if err := blocker.BlockDoH(filter.DefaultDoHEndpoints); err != nil {
				log.Fatalf("nft block DoH: %v", err)
			}
			if err := blocker.BlockTor(); err != nil {
				log.Fatalf("nft block Tor: %v", err)
			}
		}
		if *blockVPN {
			if err := blocker.BlockVPN(); err != nil {
				log.Fatalf("nft block VPN: %v", err)
			}
		}
		if ipBlockEnabled {
			blocker.SetAllowIPs(allowIPs)
		}
		if *settingsFile != "" {
			if err := blocker.AddIPv6Switch(); err != nil {
				log.Fatalf("nft: %v", err)
			}
		}
		if *steerOn {
			// For devices whose replies the router sends straight back,
			// around ARP steering: fltr fills the set (see filter.AddSNAT4).
			if err := blocker.AddSNAT4(*iface); err != nil {
				log.Fatalf("nft: %v", err)
			}
		}
	}

	// Anonymous proxies: too many for nftables, so checked against the
	// connections devices make (see anonWatch).
	var anon *anonWatch
	anonURL := strings.TrimSpace(*anonList)
	if anonURL == "" {
		anonURL = filter.AnonymousList
	}
	if blocker != nil && *blockVPN && !strings.EqualFold(anonURL, "none") {
		anon = newAnonWatch(blocker, func(e BlockEvent) {
			if *supervised {
				writeBlockEvent(ctl, e)
			}
		}, append(slices.Clone(allowIPs), seedIPs...))
		if allowIPv6 {
			anon.nat64 = filter.WellKnownNAT64
		}
		go func() {
			anon.load(anonURL)
			go anon.run(anonSweep, make(chan struct{}))
			if *refresh <= 0 {
				return
			}
			for range time.Tick(*refresh) {
				anon.load(anonURL)
			}
		}()
	}

	// Safe-search DNS resolver. Clients whose DNS reaches this host get
	// forced-safe answers for the covered sites, blocked domains sinkholed, and
	// normal resolution for the rest. It starts before the lists download, with
	// safe search, the allowlist and the always-blocked domains, and DNS is
	// redirected to it only once it answers. In bridge mode, clients' traffic
	// already crosses the appliance, so a redirect before then would leave the whole
	// LAN without DNS while the lists download (a minute or more).
	var bl *filter.Blocklist
	var ss *filter.SafeSearch
	listsLoaded := make(chan struct{})
	if *dnsAddr != "" {
		ss = filter.NewSafeSearch(withDNSPort(*upstream1), withDNSPort(*upstream2))
		ss.SetBlockIPv6(!allowIPv6)
		ss.SetAllowECH(*allowECH)

		bl = filter.NewBlocklist()
		for _, d := range allow {
			bl.Allow(d)
		}
		bl.AddSources(domainSources)
		ss.SetBlocklist(bl)
		// Tell fltr about blocked lookups, for its block log; unsupervised,
		// log them.
		reporter := newBlockReporter(func(e BlockEvent) {
			if *supervised {
				writeBlockEvent(ctl, e)
				return
			}
			log.Printf("dns: blocked %s for %s (%s, %s)", e.Host, e.Client, e.List, e.Category)
		})
		ss.SetOnBlock(reporter.report)
		// Tell fltr what each device looks up, once a minute, for its
		// history and to name connections it saw no name for.
		// Anonymous proxies reached by name are ordinary servers.
		var onLookup []func(filter.Lookup)
		if *supervised {
			lookups := newLookupReporter(func(e NetEvent) { writeNetEvent(ctl, e) })
			onLookup = append(onLookup, lookups.record)
			go lookups.run(time.Minute, make(chan struct{}))
		}
		if anon != nil {
			onLookup = append(onLookup, anon.lookup)
		}
		if len(onLookup) > 0 {
			ss.SetOnLookup(func(l filter.Lookup) {
				for _, f := range onLookup {
					f(l)
				}
			})
		}
		var allows *filter.DeviceAllows
		if *allowFile != "" {
			allows = filter.NewDeviceAllows(*allowFile)
			go allows.Watch(5*time.Second, make(chan struct{}))
			ss.SetAllowed(allows.Allowed)
		}
		if *lockFile != "" {
			locks := filter.NewDeviceLocks(*lockFile, func(ip netip.Addr) net.HardwareAddr { return netinfo.NeighborMAC(ip, "") })
			go locks.Watch(5*time.Second, make(chan struct{}))
			ss.SetLocked(locks.Check)
		}
		if *profileFile != "" {
			profiles := filter.NewProfiles(*profileFile)
			go profiles.Watch(time.Second, make(chan struct{}))
			ss.SetProfiles(profiles.Held, profiles.Guest)
		}
		if *localName != "" {
			ifname := *iface
			ss.SetLocalNames(strings.Split(*localName, ","), func() netip.Addr { return ifaceIPv4(ifname) })
		}

		// Answers a parent who asks whether a site is blocked (CheckSite).
		var addrBlocked func(netip.Addr) bool
		if blocker != nil && ipBlockEnabled {
			addrBlocked = blocker.InRanges
		}
		ctl.SetCheck(func(name string) filter.SiteCheck {
			if allows != nil {
				allows.Reload() // a site allowed a moment ago counts
			}
			c := ss.Check(name, addrBlocked)
			select {
			case <-listsLoaded:
			default:
				c.Loading = true
			}
			return c
		})

		errc, err := ss.Start(*dnsAddr)
		if err != nil {
			log.Fatalf("dns resolver: %v", err)
		}
		go func() { log.Fatalf("dns resolver: %v", <-errc) }()
	}
	if doRedirectDNS && blocker != nil {
		if err := blocker.RedirectDNS(); err != nil {
			log.Fatalf("nft redirect dns: %v", err)
		}
	}

	// The app's "Block IPv6" setting, applied now and whenever it changes.
	if *settingsFile != "" {
		sw := &ipv6Switch{path: *settingsFile, blocker: blocker, ss: ss, allowed: allowIPv6}
		sw.apply()
		go sw.watch(2 * time.Second)
	}

	// Download the domain and IP lists in the background, so DNS keeps
	// working meanwhile. Reload builds the domain lists apart and swaps them
	// in, so lookups never wait on a download.
	// One reload at a time, so a slow one can't swap in lists older than a
	// later one's.
	var reloadMu sync.Mutex
	reloadDomains := func() {
		reloadMu.Lock()
		defer reloadMu.Unlock()
		bl.Reload(oisd.urls(), allowURLs, domainSources, allow)
	}
	// reloadIPs loads the IP lists and puts them in place: the first time
	// any load, it sets the range sets up (startup may have had none), and
	// once every list has loaded in full, a refresh with one failing keeps
	// the ranges as they are rather than drop that list's.
	ipComplete := false
	var ipMu sync.Mutex
	reloadIPs := func() {
		ipMu.Lock()
		defer ipMu.Unlock()
		prefixes, failed := filter.LoadIPBlocklistsCount(ipURLs)
		if *blockVPN {
			prefixes = append(prefixes, filter.OperaRanges...)
		}
		switch {
		case len(prefixes) == 0:
			return
		case !blocker.HasCIDRs():
			if err := blocker.BlockCIDRs(prefixes); err != nil {
				log.Fatalf("nft block CIDRs: %v", err)
			}
		case failed > 0 && ipComplete:
			log.Printf("ip-blocklist: %d of the lists didn't load, so the ranges stay as they were until the next refresh", failed)
			return
		default:
			if err := blocker.ReplaceCIDRs(prefixes); err != nil {
				log.Printf("refresh: %v", err)
				return
			}
		}
		ipComplete = failed == 0
	}
	go func() {
		defer close(listsLoaded)
		if bl != nil {
			reloadDomains()
		}
		if blocker != nil && ipBlockEnabled {
			reloadIPs()
		}
		logTotals(bl, blocker, len(seedIPs), report)
	}()
	if *steerOn {
		// Steered clients get the full lists from the start. Until then they
		// use the router directly, so waiting costs them nothing.
		<-listsLoaded
	}

	// The app's OISD setting, whenever it changes.
	if bl != nil && oisd.applies() && *settingsFile != "" {
		go func() {
			<-listsLoaded
			oisd.watch(2*time.Second, func() {
				reloadDomains()
				logTotals(bl, blocker, len(seedIPs), report)
			})
		}()
	}

	// Periodically re-fetch both blocklist layers so daily-updated lists stay
	// current without a restart.
	if *refresh > 0 && (bl != nil || (blocker != nil && ipBlockEnabled)) {
		go func() {
			t := time.NewTicker(*refresh)
			defer t.Stop()
			for range t.C {
				if bl != nil {
					reloadDomains()
				}
				if blocker != nil && ipBlockEnabled {
					reloadIPs()
				}
				logTotals(bl, blocker, len(seedIPs), report)
			}
		}()
		log.Printf("blocklist refresh every %s", *refresh)
	}

	if !*steerOn {
		// Nothing to restore on stop: the stop handler exits.
		select {}
	}

	// Clients steered before a restart, steered again at once whether or not
	// they answered the scan just now (the scan's answer wins).
	var known *steer.Known
	if all && *clientsFile != "" {
		known = steer.LoadKnown(*clientsFile)
		answered := map[netip.Addr]bool{}
		for _, c := range discovered {
			answered[c.IP] = true
			known.Saw(c.IP, c.MAC)
		}
		for _, c := range known.Targets() {
			if !answered[c.IP] && c.IP != gwIP {
				discovered = append(discovered, c)
				log.Printf("steer: steering %s (%s) again from before the restart", c.IP, c.MAC)
			}
		}
	}

	excl := &excludeWatch{path: *settingsFile, flags: flagExclude}
	exclude, _ := excl.load()
	s, err := steer.New(steer.Config{
		Interface: *iface,
		Gateway:   gwIP,
		Targets:   targets,
		Known:     discovered,
		Exclude:   exclude,
	})
	if err != nil {
		log.Fatalf("steer: %v", err)
	}
	defer s.Close()
	if *settingsFile != "" {
		go excl.watch(s, 2*time.Second)
	}
	s.Rival = func(mac net.HardwareAddr) {
		report(NetEvent{Kind: EventSteerConflict, MAC: mac.String()})
	}
	s.Full = func() {
		report(NetEvent{Kind: EventLargeNetwork, Hosts: steer.MaxClients, Full: true})
	}
	s.PinGateway = func(ip netip.Addr, mac net.HardwareAddr) error {
		return netinfo.PinNeighbor(*iface, ip, mac)
	}
	s.UnpinGateway = func(ip netip.Addr) error {
		return netinfo.UnpinNeighbor(*iface, ip)
	}
	if known != nil {
		s.Seen = known.Saw
		if err := known.Save(); err != nil {
			log.Printf("steer: saving clients: %v", err)
		}
		go func() {
			t := time.NewTicker(time.Minute)
			defer t.Stop()
			for range t.C {
				if err := known.Save(); err != nil {
					log.Printf("steer: saving clients: %v", err)
				}
			}
		}()
	}

	if all {
		// Steer hosts that join later too: at once when they announce
		// themselves, and by a periodic scan for any that were missed.
		go s.Watch()
		// A network too large to scan isn't scanned again.
		if *rescan > 0 && tooLarge == nil {
			go func() {
				t := time.NewTicker(*rescan)
				defer t.Stop()
				for range t.C {
					// A second per address: a dozing phone answers late,
					// since Wi-Fi holds broadcasts for it, and nothing
					// waits on this background scan.
					found, err := steer.DiscoverClients(*iface, gwIP, time.Second)
					if err != nil {
						log.Printf("rescan: %v", err)
						continue
					}
					for _, c := range found {
						s.Add(c.IP, c.MAC)
						if known != nil {
							known.Saw(c.IP, c.MAC)
						}
					}
				}
			}()
		}
	}

	var raDone chan struct{}
	if steerIPv6 {
		adv, err := ra.New(ra.Config{Interface: *iface, Logf: log.Printf})
		if err != nil {
			log.Fatalf("steer IPv6: %v", err)
		}
		raDone = make(chan struct{})
		go func() {
			defer close(raDone)
			adv.Run(stop) // withdraws this host as a router when stopped
			adv.Close()
		}()
		log.Printf("steering IPv6 via %s: advertising this host as the preferred router", *iface)
		// The router's own DNS address is on the link, so devices' IPv6
		// lookups would go straight to it. Bring them here, where the DNS
		// redirect takes them; without the redirect they'd go unanswered.
		if doRedirectDNS {
			ds, err := dnssteer.New(dnssteer.Config{Interface: *iface, Logf: log.Printf})
			if err != nil {
				log.Fatalf("steer IPv6 DNS: %v", err)
			}
			dnsDone := make(chan struct{})
			go func() {
				defer close(dnsDone)
				ds.Run(stop) // gives the addresses back to the router when stopped
			}()
			prev := raDone
			raDone = make(chan struct{})
			go func() { <-prev; <-dnsDone; close(raDone) }()
		} else {
			log.Print("steer IPv6: -redirect-dns is off, so lookups to the router's own IPv6 DNS address aren't filtered")
		}
	}

	log.Printf("steering %d client(s) via %s through %s", s.Len(), *iface, gwIP)
	steering.Store(true)
	s.Run(stop)
	if raDone != nil {
		<-raDone
	}
	log.Print("done")
	ctl.Close()
}

// prepareSteering resolves the gateway (the default route on iface for
// "auto") and the clients to steer (discovered on iface when all), and turns
// on forwarding with ICMP redirects off. It exits the process if any of that
// fails, since steering then would black-hole clients or let them bypass
// the filters. A subnet too large to scan isn't: tooLarge says so, and
// devices are steered as they announce themselves.
func prepareSteering(iface, gw, targetsCSV string, all bool) (gwIP netip.Addr, targets []netip.Addr, discovered []steer.Target, tooLarge *steer.TooLargeError) {
	if gw == "auto" {
		var err error
		gwIP, err = netinfo.Gateway(iface)
		if err != nil {
			log.Fatalf("auto gateway: %v", err)
		}
		log.Printf("discovered existing gateway %s on %s", gwIP, iface)
	} else {
		var err error
		gwIP, err = netip.ParseAddr(gw)
		if err != nil {
			log.Fatalf("invalid gateway IP %q", gw)
		}
	}

	// Resolve the client set: either "all" discovered hosts, or an explicit list.
	if all {
		var err error
		discovered, err = steer.DiscoverClients(iface, gwIP, 0)
		if !errors.As(err, &tooLarge) && err != nil {
			log.Fatalf("discover clients: %v", err)
		}
	} else {
		for _, s := range strings.Split(targetsCSV, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			ip, err := netip.ParseAddr(s)
			if err != nil {
				log.Fatalf("invalid target IP %q", s)
			}
			targets = append(targets, ip)
		}
		if len(targets) == 0 {
			log.Fatal("no target IPs given")
		}
	}

	if err := filter.EnableForwarding(); err != nil {
		log.Fatalf("%v", err)
	}
	if !filter.ForwardingEnabled() {
		log.Fatal("ip_forward did not take effect; refusing to steer (would black-hole clients)")
	}
	log.Print("ip forwarding enabled")
	// Without this, the kernel tells steered clients to bypass this host.
	if err := filter.DisableRedirects(iface); err != nil {
		log.Fatalf("%v", err)
	}
	if !filter.RedirectsDisabled(iface) {
		log.Fatal("send_redirects did not take effect; refusing to steer (clients would be redirected past the filters)")
	}
	log.Print("ICMP redirects disabled")
	return gwIP, targets, discovered, tooLarge
}

// logTotals logs one summary line with everything currently blocked: domains
// in the DNS sinkhole, plus IP ranges and individual IPs in the nftables sets.
// bl and blocker may be nil when that layer is off. It reports the domains
// by kind of site to fltr (EventBlocklist).
func logTotals(bl *filter.Blocklist, blocker *filter.IPBlocker, seedIPs int, report func(NetEvent)) {
	domains := 0
	if bl != nil {
		domains = bl.Len()
		report(NetEvent{Kind: EventBlocklist, Domains: bl.Categories()})
	}
	var ranges4, ranges6 int
	var addrs4 uint64
	if blocker != nil {
		ranges4, ranges6, addrs4 = blocker.CIDRStats()
	}
	log.Printf("blocking %s domains, %s IP ranges (%s IPv4 addresses), %s individual IPs",
		commas(uint64(domains)), commas(uint64(ranges4+ranges6)), commas(addrs4), commas(uint64(seedIPs)))
}

// commas formats n with thousands separators.
func commas(n uint64) string {
	s := strconv.FormatUint(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// runCheck prints, for each comma-separated domain or IP in targets, whether
// the configuration c was built from blocks it and which lists include it.
// Domains that are not sinkholed are also resolved and their addresses
// checked against the IP lists.
func runCheck(targets string, c *filter.Checker, dnsOn, allowIPv6 bool) {
	for _, t := range strings.Split(targets, ",") {
		if t = strings.TrimSpace(t); t == "" {
			continue
		}
		if ip, err := netip.ParseAddr(t); err == nil {
			checkIP(t, ip, c, allowIPv6)
			continue
		}

		name := strings.ToLower(strings.TrimSuffix(t, "."))
		hits, allowedBy := c.Domain(name)
		blocked := len(hits) > 0 && len(allowedBy) == 0
		for _, h := range hits {
			blocked = blocked || h.Forced
		}
		switch {
		case !dnsOn:
			fmt.Printf("%s: DNS filtering disabled (-dns \"\")\n", name)
		case blocked:
			fmt.Printf("%s: BLOCKED (DNS sinkhole)\n", name)
		case len(hits) > 0:
			fmt.Printf("%s: allowed by allowlist:\n", name)
			printHits(allowedBy)
			fmt.Println("  despite:")
		default:
			if safe, ok := filter.SafeSearchHost(name); ok {
				fmt.Printf("%s: not blocked; answered with %s (safe search)\n", name, safe)
			} else {
				fmt.Printf("%s: not blocked by DNS\n", name)
			}
		}
		printHits(hits)
		if dnsOn && blocked {
			continue // clients never get an address to connect to
		}

		// Safe-search sites are answered with the safe host's addresses.
		lookup := name
		if safe, ok := filter.SafeSearchHost(name); ok && dnsOn {
			lookup = safe
		}
		addrs, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip", lookup)
		if err != nil {
			fmt.Printf("  resolve: %v\n", err)
			continue
		}
		for _, ip := range addrs {
			checkIP("  resolves to "+ip.Unmap().String(), ip, c, allowIPv6)
		}
	}
}

// checkIP prints whether forwarded traffic to ip is dropped, labeled label.
func checkIP(label string, ip netip.Addr, c *filter.Checker, allowIPv6 bool) {
	ip = ip.Unmap()
	switch {
	case ip.Is6() && !allowIPv6:
		fmt.Printf("%s: BLOCKED (all forwarded IPv6 is dropped; -ipv6 allows it)\n", label)
	case filter.IsReservedAddr(ip):
		fmt.Printf("%s: not blocked (reserved/private range, never blocked)\n", label)
	default:
		hits, allowed := c.IP(ip)
		switch {
		case len(hits) > 0:
			fmt.Printf("%s: BLOCKED (IP)\n", label)
			printHits(hits)
		case len(allowed) > 0:
			fmt.Printf("%s: allowed by IP allowlist, despite:\n", label)
			printHits(allowed)
		default:
			fmt.Printf("%s: not blocked by IP\n", label)
		}
	}
}

func printHits(hits []filter.Hit) {
	for _, h := range hits {
		fmt.Printf("    %s (%s)\n", h.List, h.Entry)
	}
}

// withDNSPort returns addr unchanged if it already carries a port, otherwise it
// appends the standard DNS port 53. Empty input stays empty (ignored upstream).
func withDNSPort(addr string) string {
	if addr == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(addr, "53")
}

// ifaceIPv4 returns the first IPv4 address on the interface, or an invalid
// address.
func ifaceIPv4(name string) netip.Addr {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return netip.Addr{}
	}
	addrs, _ := ifi.Addrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP.To4()); ok && n.IP.To4() != nil {
				return ip
			}
		}
	}
	return netip.Addr{}
}
