// fltr blocks YouTube (or other nDPI-detected protocols) for sources matching
// an IP address, MAC address or JA4 fingerprint. It runs as a Ramekin app
// on a gokrazy device, either on the router or on a one-interface appliance next to
// it (with its network protection steering the LAN's traffic through it). It is a port of
// gk-fltr.
//
// The first packets of every forwarded connection are handed to userspace,
// inline via NFQUEUE or as copies via NFLOG, and classified with nDPI. Flows
// that match are dropped and added to an nftables set that rejects the rest
// of the connection. TCP clients are sent a RST and
// UDP (QUIC) clients an ICMP port unreachable, so they fail immediately.
//
// Usage:
//
//	fltr [flags]                 filter forwarded traffic (the Ramekin app)
//	fltr inspect [flags] FILE    classify a pcap file offline
//	fltr protocols [QUERY...]    search the protocols nDPI can detect
//	fltr pair [flags]            show the app pairing QR code
//	fltr health                  exit 0 once filtering (Ramekin health check)
//	fltr network [flags]         run network protection (normally started by fltr)
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	_ "time/tzdata" // gokrazy has no zoneinfo files; needed for -timezone

	"github.com/ascension-association/FLTR-appliance/internal/api"
	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
	"github.com/ascension-association/FLTR-appliance/internal/conntrack"
	"github.com/ascension-association/FLTR-appliance/internal/devinfo"
	"github.com/ascension-association/FLTR-appliance/internal/engine"
	"github.com/ascension-association/FLTR-appliance/internal/filter"
	"github.com/ascension-association/FLTR-appliance/internal/firewall"
	"github.com/ascension-association/FLTR-appliance/internal/history"
	"github.com/ascension-association/FLTR-appliance/internal/labels"
	"github.com/ascension-association/FLTR-appliance/internal/mdns"
	"github.com/ascension-association/FLTR-appliance/internal/ndpi"
	"github.com/ascension-association/FLTR-appliance/internal/netinfo"
	"github.com/ascension-association/FLTR-appliance/internal/netpkt"
	"github.com/ascension-association/FLTR-appliance/internal/network"
	"github.com/ascension-association/FLTR-appliance/internal/policy"
	"github.com/ascension-association/FLTR-appliance/internal/quota"
	"github.com/ascension-association/FLTR-appliance/internal/remote"
	"github.com/ascension-association/FLTR-appliance/internal/reset"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
	"github.com/ascension-association/FLTR-appliance/internal/speedtest"
	"github.com/ascension-association/FLTR-appliance/internal/v6watch"
	"github.com/ascension-association/FLTR-appliance/p2p"
)

// listFlag collects repeated flag values; comma-separated values are split.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error {
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			*l = append(*l, v)
		}
	}
	return nil
}

// common holds the flags shared by run and inspect.
type common struct {
	ips, macs, ja4s listFlag
	rulesFile       string
	labelsFile      string
	settingsFile    string // set by run when the API is enabled
	inlineRules     string // rules-file text from FLTR_RULES, set by run
	protos          string
	license         string
	maxPackets      int
	verbose         bool
	allowance       time.Duration
	// sessionDevices, if set, returns each person's devices signed in on
	// FLTR's page, by MAC address (see api.Server.SessionDevices).
	sessionDevices func() map[string][]string
	// dayStart, once set, returns when the day of screen time containing
	// now started (the daily reset), for allowances by day of the week.
	dayStart atomic.Pointer[func(time.Time) time.Time]
}

// today is the weekday the day of screen time started on: until the
// daily reset, the day before's.
func (c *common) today() time.Weekday {
	now := time.Now()
	if f := c.dayStart.Load(); f != nil {
		return (*f)(now).Weekday()
	}
	return now.Weekday()
}

// defaultProtocols is the protocol list until a parent chooses in the app:
// every category the app offers but calls (VoIP), so calling home doesn't
// use up screen time. Everything outside those categories, such as websites
// and email, always counts (see api.NotCounted). Most parents never open the
// list, so it starts nearly full; they untick what they don't want counted.
// The app's "Use FLTR's default" goes back to it.
const defaultProtocols = "category:Media,category:SocialNetwork,category:Streaming,category:Video," +
	"category:Game,category:Chat,category:Music,category:Shopping," +
	"category:ArtifIntelligence,category:Children,category:Download,category:VPN,category:Crypto_Currency"

func (c *common) register(fs *flag.FlagSet) {
	fs.Var(&c.ips, "ip", "block sources with this IP address or prefix (repeatable)")
	fs.Var(&c.macs, "mac", "block sources with this MAC address (repeatable)")
	fs.Var(&c.ja4s, "ja4", "block sources with this JA4 fingerprint; '*' wildcards allowed (repeatable)")
	fs.StringVar(&c.rulesFile, "rules", "", "file with one rule per line: \"ip|mac|ja4 <value> [user=NAME] [allow=DURATION]\"; reloaded when it changes")
	fs.StringVar(&c.labelsFile, "labels", "", "file naming client software by JA4: \"<ja4 pattern> <label>\" per line; reloaded when it changes")
	fs.DurationVar(&c.allowance, "allowance", 0, "daily allowance for rules and users without allow= (0: always blocked)")
	fs.StringVar(&c.protos, "protocols", defaultProtocols, "comma-separated nDPI protocol names, or category:NAME for a whole category, to block (see: fltr protocols)")
	fs.StringVar(&c.license, "ndpi-license", "not-for-profit", "nDPI license mode: not-for-profit, for-profit-lgpl or for-profit-dual")
	fs.IntVar(&c.maxPackets, "max-packets", 24, "packets per flow to inspect before giving up")
	fs.BoolVar(&c.verbose, "v", false, "log every classified flow, not just blocked ones")
}

// policy builds the policy from the flags, the settings file and the rules
// file.
func (c *common) policy() (*policy.Policy, error) {
	set := &settings.Settings{}
	if c.settingsFile != "" {
		var err error
		if set, err = settings.Load(c.settingsFile); err != nil {
			return nil, err
		}
	}
	return c.policyWith(set)
}

// policyWith builds the policy with set in place of the settings file.
func (c *common) policyWith(set *settings.Settings) (*policy.Policy, error) {
	var b policy.Builder
	if c.allowance < 0 || c.allowance > 24*time.Hour {
		return nil, fmt.Errorf("invalid -allowance %s", c.allowance)
	}
	b.SetDefaultAllowance(c.allowance)
	b.SetToday(c.today)
	// The app's per-device rules go first, so they win over broader rules.
	if err := set.Apply(&b); err != nil {
		return nil, fmt.Errorf("settings: %w", err)
	}
	// Devices signed in on FLTR's page count as their person's.
	if c.sessionDevices != nil {
		byUser := c.sessionDevices()
		for _, user := range slices.Sorted(maps.Keys(byUser)) {
			if _, ok := set.Users[user]; !ok {
				continue // no longer a person
			}
			for _, mac := range byUser[user] {
				if err := b.Add("mac", mac, "user="+user); err != nil {
					log.Printf("signed-in device %s for %s: %v", mac, user, err)
				}
			}
		}
	}
	for _, kv := range []struct {
		kind string
		vals []string
	}{{"ip", c.ips}, {"mac", c.macs}, {"ja4", c.ja4s}} {
		for _, v := range kv.vals {
			if err := b.Add(kv.kind, v); err != nil {
				return nil, err
			}
		}
	}
	if c.inlineRules != "" {
		if err := b.Parse(strings.NewReader(c.inlineRules)); err != nil {
			return nil, fmt.Errorf("%s: %w", rulesEnv, err)
		}
	}
	if c.rulesFile != "" {
		if err := b.ParseFile(c.rulesFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return b.Policy(), nil
}

func (c *common) labels() (*labels.Labels, error) {
	if c.labelsFile == "" {
		return nil, nil
	}
	return labels.ParseFile(c.labelsFile)
}

func (c *common) module() (*ndpi.Module, []uint16, error) {
	lic, err := ndpi.ParseLicense(c.license)
	if err != nil {
		return nil, nil, err
	}
	mod, err := ndpi.New(lic)
	if err != nil {
		return nil, nil, err
	}
	ids, err := resolveProtocols(mod, c.protos)
	if err != nil {
		mod.Close()
		return nil, nil, err
	}
	if len(ids) == 0 {
		mod.Close()
		return nil, nil, errors.New("no protocols to block")
	}
	return mod, ids, nil
}

func formatDecision(d engine.Decision) string {
	verdict := "allow"
	switch {
	case d.Block:
		verdict = "BLOCK"
	case d.Metered:
		verdict = "METER" // allowed under an allowance
	}
	proto := "udp"
	if d.Tuple.Proto == 6 {
		proto = "tcp"
	}
	s := fmt.Sprintf("%s %s %s -> %s %s", verdict, proto, d.Client, d.Server, d.Class)
	if d.MAC != nil {
		s += " mac=" + d.MAC.String()
	}
	if d.Host != "" {
		s += " host=" + d.Host
	}
	if d.JA4 != "" {
		s += " ja4=" + d.JA4
	}
	if d.Label != "" {
		if strings.ContainsAny(d.Label, " \"") {
			s += " client=" + strconv.Quote(d.Label)
		} else {
			s += " client=" + d.Label
		}
	}
	if d.Rule != "" {
		s += " rule=" + strings.ReplaceAll(d.Rule, " ", ":")
	}
	if d.User != "" {
		s += " user=" + d.User
	}
	if d.Allowance > 0 {
		s += " allowance=" + fmtDur(d.Allowance)
	}
	return s
}

// fmtDur formats d like "1h30m" or "45m".
func fmtDur(d time.Duration) string {
	s := d.Round(time.Second).String()
	s = strings.TrimSuffix(s, "0s")
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	if s == "" {
		return "0s"
	}
	return s
}

// groupName renders an allowance group for logs: "alice" for a user, or the
// rule for a rule's own allowance.
func groupName(g string) string {
	if u, ok := strings.CutPrefix(g, "user:"); ok {
		return u
	}
	return strings.TrimPrefix(g, "rule:")
}

func main() {
	log.SetFlags(0)
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "-version" || os.Args[1] == "--version") {
		fmt.Println("fltr", version)
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "protocols" {
		if err := protocols(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "network" {
		network.Main(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "pair" {
		if err := pair(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "health" {
		if err := health(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "labels-import" {
		if err := labelsImport(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "inspect" {
		if err := inspect(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("fltr", flag.ExitOnError)
	var c common
	c.register(fs)
	var (
		mode         = fs.String("mode", "auto", "how packets reach fltr: queue (inline, needs CONFIG_NFT_QUEUE), log (passive, needs CONFIG_NETFILTER_NETLINK_LOG) or auto (queue; falls back to log only with -fail-open)")
		failOpen     = fs.Bool("fail-open", false, "let traffic through unfiltered when fltr is down, overloaded or cannot track a flow (default: fail closed, drop new connections' packets)")
		blockLog     = fs.String("block-log", "", "append blocked flows as JSON lines to this file, e.g. /data/blocks.jsonl")
		blockLogMax  = fs.Int64("block-log-max-size", 10<<20, "rotate the block log to FILE.1 when it exceeds this many bytes (0: no limit)")
		table        = fs.String("table", "gk_fltr", "nftables table name (family inet)")
		priority     = fs.Int("priority", -10, "forward chain priority")
		queueNum     = fs.Uint("queue-num", 4269, "NFQUEUE numbers used in queue mode (this one and the next)")
		group        = fs.Uint("nflog-group", 4269, "NFLOG group used in log mode")
		blockTimeout = fs.Duration("block-timeout", 10*time.Minute, "how long a blocked connection stays blocked")
		noReset      = fs.Bool("no-reset", false, "do not send TCP RSTs or ICMP errors to blocked clients")
		statePath    = fs.String("state", "", "file where allowance use is kept across restarts, e.g. /data/state.json")
		resetTime    = fs.String("reset-time", "00:00", "local time of day (HH:MM) when daily allowances reset")
		timezone     = fs.String("timezone", "Local", "timezone for -reset-time, e.g. America/Denver (Local is UTC unless the TZ environment variable is set)")
		activeBytes  = fs.Uint64("active-bytes", 64<<10, "bytes a user's allowed connections must move in a usage interval for it to count as active")
		usageEvery   = fs.Duration("usage-interval", time.Minute, "how often allowance use is measured; each active interval is charged in full")
		apiAddrs     listFlag
		apiDir       = fs.String("api-dir", defaultAPIDir, "where the app API keeps its token, TLS certificate and settings.json")
		apiURL       = fs.String("api-url", "", "URL the app uses to reach the API, for the pairing QR code (default: from the first -api address)")
		networkMode  = fs.String("network", "auto", "run network protection (ARP steering, safe-search DNS): auto (only on a one-interface appliance next to the router), on or off")
		networkArgs  = fs.String("network-args", "", "options for network protection, space-separated, e.g. \"-targets=192.168.1.50,192.168.1.51 -ech\"")
		readyFile    = fs.String("ready-file", defaultReadyFile, "file written once filtering has started, which fltr health checks")
		remoteOn     = fs.Bool("remote", true, "let phones that turn on remote access in the app reach the app API away from home, through FLTR's relays; the appliance connects to the relays only while a phone has it on")
		remoteRelays = fs.String("remote-relays", p2p.Relays, "relays for remote access: a /dnsaddr/ name or relay addresses ending in /p2p/<peer ID>, comma-separated")
		remotePort   = fs.Int("remote-port", 0, "UDP and TCP port for remote access (0: any free port)")
		unpair       = fs.String("unpair", "", "unpair every app once per distinct value (e.g. a date) by replacing the API token; later starts with the same value keep the token")
		pageAddr     = fs.String("page", ":80", `address for FLTR's page for everyone on the home network (with the app API), or "" for none`)
		pageTLS      = fs.String("page-tls", ":443", `address for FLTR's page over HTTPS, once it has the certificate for my.fltr.us (-page-cert), or "" for none`)
		pageCertURL  = fs.String("page-cert", pageCertBase, `URL the certificate for my.fltr.us and its encrypted key are published under (by .github/workflows/page-cert.yml), or "" for none`)
		pageName     = fs.String("page-name", strings.Join(api.DefaultPageNames, ","), "comma-separated names FLTR's page answers to, the first being the one to tell people; network protection's resolver answers them, and .local names are announced with multicast DNS")
		autoPair     = fs.Bool("auto-pair", true, "until an app has paired, let the first app on the home network pair without the QR code")
		pairWindow   = fs.Duration("auto-pair-window", 72*time.Hour, "close -auto-pair this long after setup (first start or a factory reset) if no app has paired, counted from when the clock is set; 0 for no limit")
		logPairing   = fs.String("log-pairing", "new", "when to log the app pairing QR code: new (when the token is created), always (at every start) or never")
		resetButton  = fs.Bool("reset-button", true, "factory reset (forget paired apps, settings, allowance use and the block log) when the appliance's RST button is held while it powers on, and stays held 5s after fltr starts")
		deviceInfo   = fs.Bool("device-info", true, "learn what devices are (manufacturer, model, name) from their DHCP requests, mDNS and SSDP/UPnP announcements on the home network, for the app")
		ja4Lists     = fs.Bool("ja4-lists", true, "download JA4 fingerprint lists while running: known malware and security testing tools (r3m0s's database and FoxIO's mapping, daily) and names for ordinary software (ja4db, once)")
		riskAlerts   = fs.Bool("risk-alerts", true, "tell the parent about connections nDPI finds risky: a known exploit pattern, a password sent without encryption, a machine-made host name (the app's threat alerts switch can also turn it off)")
		uploadAlerts = fs.Bool("upload-alerts", true, "tell the parent when a smart home device sends far more to the internet in an hour than it learned to in its first week (the app's threat alerts switch can also turn it off)")
		scanAlerts   = fs.Bool("scan-alerts", true, "tell the parent when a device tries to reach many internet addresses, and keep a smart home device that does to the addresses it looks up (the app's threat alerts switch can also turn it off)")
	)
	fs.Var(&apiAddrs, "api", "address for the app API (HTTPS), or off; connections from outside the home network are refused (repeatable; default :8443)")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: fltr [flags]\n       fltr inspect [flags] FILE.pcap\n       fltr protocols [flags] [QUERY...]\n       fltr pair [flags]\n       fltr health [flags]\n\n"+
			"Flags may also be given in $%s, which is parsed after the command line,\n"+
			"and rules (rules-file syntax, separated by ';') in $%s.\n\nflags:\n", argsEnv, rulesEnv)
		fs.PrintDefaults()
	}
	envArgs, err := splitArgs(os.Getenv(argsEnv))
	if err != nil {
		return fmt.Errorf("$%s: %w", argsEnv, err)
	}
	fs.Parse(append(args, envArgs...))
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %q", fs.Args())
	}
	pageNames := splitNames(*pageName)
	c.inlineRules = inlineRules(os.Getenv(rulesEnv))
	if *mode != "auto" && *mode != "queue" && *mode != "log" {
		return fmt.Errorf("invalid -mode %q (want auto, queue or log)", *mode)
	}
	if *queueNum > 0xfffe {
		return fmt.Errorf("invalid -queue-num %d", *queueNum)
	}
	if *logPairing != "new" && *logPairing != "always" && *logPairing != "never" {
		return fmt.Errorf("invalid -log-pairing %q (want new, always or never)", *logPairing)
	}
	loc, err := time.LoadLocation(*timezone)
	if err != nil {
		return fmt.Errorf("invalid -timezone: %w", err)
	}
	resetAt, err := time.Parse("15:04", *resetTime)
	if err != nil {
		return fmt.Errorf("invalid -reset-time %q (want HH:MM)", *resetTime)
	}
	if *usageEvery < time.Second {
		return fmt.Errorf("invalid -usage-interval %s", *usageEvery)
	}
	if *networkMode != "auto" && *networkMode != "on" && *networkMode != "off" {
		return fmt.Errorf("invalid -network %q (want auto, on or off)", *networkMode)
	}

	var resetMono time.Time // when this start reset the appliance, if it did
	var resetFailed bool    // a reset left something behind, perhaps an app's token
	resetFiles := []string{*statePath}
	if *blockLog != "" {
		resetFiles = append(resetFiles, *blockLog, *blockLog+".1")
	}
	switch {
	case *apiDir != "" && reset.Requested(*apiDir):
		// An app asked for a factory reset (POST /api/v1/reset) and fltr
		// stopped to do it. The clock was right then, and still is.
		at := time.Now()
		if err := reset.Wipe(*apiDir, resetFiles, at, lastGoodTime(*apiDir)); err != nil {
			log.Printf("reset: %v", err)
			resetFailed = true
		} else {
			log.Printf("reset: FLTR is back to factory settings, as the app asked: no apps are paired, and the first app to tap \"Find my FLTR appliance\" pairs")
			resetMono = at
		}
	case *resetButton:
		resetMono, resetFailed = factoryReset(*apiDir, resetFiles)
	}
	if resetFailed {
		// What's left may include a removed phone's token, so no app may
		// connect: filtering goes on without the app API until a reset
		// succeeds. An app's request stays, so the next start tries again.
		log.Printf("reset: it didn't finish, so the app API is off; restart the appliance to try again, or hold RST as it starts")
	}
	// stopForReset stops fltr once an app asked for a factory reset; it
	// starts again (Ramekin restarts it) and does the reset.
	stopForReset := make(chan struct{})
	var resetOnce sync.Once
	// lastReset is when the RST button last reset the appliance, once known.
	var lastReset atomic.Pointer[time.Time]
	var lastImpostorCheck time.Time // smart home impostors, checked once a minute
	settleReset := func() {
		var ago time.Duration
		if !resetMono.IsZero() {
			ago = time.Since(resetMono) // monotonic: unaffected by the clock being set
		}
		t := reset.Settle(*apiDir, time.Now(), ago)
		lastReset.Store(&t)
	}
	settleReset()

	var creds *api.Credentials
	home := &api.HomeNet{}
	if apiAddrs, err = apiAddresses(apiAddrs); err != nil {
		return err
	}
	if resetFailed {
		apiAddrs = nil
	}
	if len(apiAddrs) > 0 {
		if *unpair != "" {
			rotated, err := unpairOnce(*apiDir, *unpair)
			if err != nil {
				return fmt.Errorf("-unpair: %w", err)
			}
			if rotated {
				log.Printf("app API: unpaired every app (-unpair=%s); pair again with the new QR code", *unpair)
			}
		}
		var created bool
		if creds, created, err = api.LoadCredentials(*apiDir); err != nil {
			return fmt.Errorf("app API: %w", err)
		}
		c.settingsFile = filepath.Join(*apiDir, "settings.json")
		if *logPairing == "always" || (created && *logPairing == "new") {
			if err := logPairingWhenReady(creds, *apiURL, apiAddrs, home); err != nil {
				return err
			}
		}
	}

	pol, err := c.policy()
	if err != nil {
		return err
	}
	if pol.Empty() {
		if len(apiAddrs) > 0 {
			log.Printf("no rules yet; nothing is blocked until users are added in the app or a rules file")
		} else {
			log.Printf("warning: no rules configured; nothing will be blocked")
		}
	}
	var curPol atomic.Pointer[policy.Policy]
	curPol.Store(pol)
	lbls, err := c.labels()
	if err != nil {
		return err
	}
	var curLabels atomic.Pointer[labels.Labels]
	curLabels.Store(lbls)

	// The timezone: the app's choice (settings.json) over -timezone. Only the
	// appliance's clock and this count; devices' own clocks and timezones never do.
	tzSource := "appliance"
	if *timezone == "Local" && os.Getenv("TZ") == "" {
		tzSource = "default"
	}
	if c.settingsFile != "" {
		if set, err := settings.Load(c.settingsFile); err == nil && set.TimeZone != "" {
			if l, err := time.LoadLocation(set.TimeZone); err != nil {
				log.Printf("the app's timezone %q: %v; using -timezone", set.TimeZone, err)
			} else {
				loc, tzSource = l, "app"
			}
		}
	}
	applianceLoc, applianceTZSource := loc, tzSource
	var tzMu sync.Mutex

	tracker := quota.New(quota.Config{
		Location:    loc,
		ResetAt:     time.Duration(resetAt.Hour())*time.Hour + time.Duration(resetAt.Minute())*time.Minute,
		Interval:    *usageEvery,
		ActiveBytes: *activeBytes,
		StatePath:   *statePath,
	})
	periodStart := tracker.PeriodStart
	c.dayStart.Store(&periodStart)
	if err := tracker.Load(time.Now()); err != nil {
		log.Printf("loading allowance state: %v (starting fresh)", err)
	}
	defer func() {
		if err := tracker.Save(); err != nil {
			log.Printf("saving allowance state: %v", err)
		}
	}()
	var trackerDirty atomic.Bool
	mod, protos, err := c.module()
	if err != nil {
		return err
	}
	defer mod.Close()
	// What to meter and block: -protocols, unless the app chose a list
	// (settings.json). curProtos is the list in effect, for GET /status.
	defaultProtos := splitProtocols(c.protos)
	activeProtos := defaultProtos
	if c.settingsFile != "" {
		if set, err := settings.Load(c.settingsFile); err != nil {
			log.Printf("loading the app's protocols: %v; using -protocols", err)
		} else if set.Protocols != nil {
			if ids, err := resolveProtocols(mod, strings.Join(set.Protocols, ",")); err != nil || len(ids) == 0 {
				log.Printf("the app's protocols %q: %v; using -protocols", set.Protocols, err)
			} else {
				protos, activeProtos = ids, set.Protocols
			}
		}
	}
	var curProtos atomic.Pointer[[]string]
	curProtos.Store(&activeProtos)

	var blocks *blocklog.Writer
	if *blockLog != "" {
		if blocks, err = blocklog.Open(*blockLog, *blockLogMax); err != nil {
			return fmt.Errorf("opening block log: %w", err)
		}
		defer blocks.Close()
	}
	// The long-term history (history/ in the API directory): every change a
	// parent made, and hourly block and use metrics. It never ages out.
	sink := &blockSink{log: blocks}
	if creds != nil {
		h, err := history.Open(filepath.Join(*apiDir, "history"))
		if err != nil {
			return fmt.Errorf("opening history: %w", err)
		}
		sink.hist, sink.hourly = h, history.NewHourly(h)
		defer sink.close()
	}
	// Domains network protection blocks by kind of site, for GET /metrics.
	var blockedDomains atomic.Pointer[map[string]int]
	var bwErr string
	// Bandwidth per device and site, for the history (if any), and for each
	// user's time: every site counts, not only what's on the protocol list.
	bw := newBandwidth(sink.hourly, home.Contains, func(ip netip.Addr) (string, string) {
		device := "ip " + ip.String()
		mac := lookupARP(ip)
		if mac != nil {
			device = "mac " + mac.String()
		}
		m, _ := curPol.Load().Match(ip, mac, "")
		return m.User, device
	})
	bw.activeBytes, bw.every = *activeBytes, *usageEvery
	catalog := protocolCatalog(mod)
	var notCounted atomic.Pointer[map[string]bool]
	// setCounted takes the protocol list: the apps left out of it don't
	// count (see api.NotCounted).
	setCounted := func(list []string) {
		m := api.NotCounted(catalog, list)
		notCounted.Store(&m)
	}
	setCounted(activeProtos)
	bw.notCounted = func(app string) bool { return (*notCounted.Load())[strings.ToLower(app)] }

	var inj *firewall.Injector
	if !*noReset {
		if inj, err = firewall.NewInjector(); err != nil {
			return err
		}
		defer inj.Close()
	}

	// fw is set once capture has started. Packets can reach the queue
	// listeners before that (a queue rule left from the last run), so the
	// decision callback reads liveFW, set at the same time, and skips the
	// kernel shortcuts until then: those packets still get their verdict.
	var fw *firewall.Firewall
	var liveFW atomic.Pointer[firewall.Firewall]
	// apiSrv is set before capture starts, if the API is enabled.
	// The appliance's own MAC addresses, to leave it out of GET /devices.
	selfMACs := localMACs()
	var apiSrv *api.Server
	// JA4 lists downloaded while running (see ja4feeds.go), nil without.
	var ja4 *ja4Feeds
	if *ja4Lists {
		dir := ""
		if creds != nil {
			dir = *apiDir
		}
		ja4 = newJA4Feeds(dir)
		go ja4.run()
	}
	// labelFor names client software: labels.txt first, then ja4db.
	labelFor := func(fp string) string {
		if l := curLabels.Load().Lookup(fp); l != "" {
			return l
		}
		return ja4.label(fp)
	}
	// Flow risks nDPI finds (see risk.go); set further down.
	var risks *riskWatch
	eng := engine.New(engine.Config{
		Module:     mod,
		Protocols:  protos,
		MaxPackets: c.maxPackets,
		FailClosed: !*failOpen,
		LookupMAC:  lookupARP,
		Label:      func(ja4 string) string { return labelFor(ja4) },
		Admit: func(m policy.Match) bool {
			return tracker.Remaining(m.Group, m.Allowance, time.Now()) > 0
		},
		OnDecision: func(d engine.Decision) {
			fw := liveFW.Load() // nil until capture has started
			bw.note(d, time.Now())
			risks.noted(d, time.Now())
			if apiSrv != nil {
				apiSrv.Seen(d.Client.Addr(), d.MAC, d.Label, d.JA4, d.Host, time.Now())
			}
			if d.Metered {
				if fw != nil {
					if err := fw.Meter(d.Tuple.Proto, d.Client, d.Server); err != nil {
						log.Printf("metering %s -> %s: %v", d.Client, d.Server, err)
					}
				}
				info := quota.Info{Class: d.Class, Host: d.Host, JA4: d.JA4, Rule: d.Rule, User: d.User}
				if d.MAC != nil {
					info.MAC = d.MAC.String()
				}
				tracker.Track(quota.Flow(d.Tuple), d.Group, info)
				trackerDirty.Store(true)
				left := tracker.Remaining(d.Group, d.Allowance, time.Now())
				log.Printf("%s left=%s", formatDecision(d), fmtDur(left))
				return
			}
			if !d.Block {
				// In queue mode, let the rest of the flow skip the queue.
				if fw != nil {
					if err := fw.Allow(d.Tuple.Proto, d.Client, d.Server); err != nil {
						log.Printf("allowing %s -> %s: %v", d.Client, d.Server, err)
					}
				}
				if c.verbose {
					log.Print(formatDecision(d))
				}
				return
			}
			if fw != nil {
				if err := fw.Block(d.Tuple.Proto, d.Client, d.Server); err != nil {
					log.Printf("blocking %s -> %s: %v", d.Client, d.Server, err)
				}
			}
			if inj != nil && d.CanReset {
				if err := inj.Reset(d.Server, d.Client, d.ResetSeq); err != nil {
					log.Printf("resetting %s: %v", d.Client, err)
				}
			}
			if inj != nil && d.Trigger != nil {
				if err := inj.Unreachable(d.Server.Addr(), d.Trigger); err != nil {
					log.Printf("sending ICMP unreachable to %s: %v", d.Client, err)
				}
			}
			log.Print(formatDecision(d))
			if sink.enabled() && fw != nil {
				if err := sink.Write(blockEntry(d, fw.Mode(), time.Now())); err != nil {
					log.Printf("writing block log: %v", err)
				}
			}
		},
	}, pol)
	defer eng.Close()
	bw.hostApp = eng.HostApp

	// setPolicy builds the policy, with set in place of the settings file
	// unless nil, and puts it into effect. Both the reload loop and the API
	// call it.
	var polMu sync.Mutex
	setPolicy := func(set *settings.Settings) (*policy.Policy, error) {
		polMu.Lock()
		defer polMu.Unlock()
		var p *policy.Policy
		var err error
		if set != nil {
			p, err = c.policyWith(set)
		} else {
			p, err = c.policy()
		}
		if err != nil {
			return nil, err
		}
		eng.SetPolicy(p)
		curPol.Store(p)
		return p, nil
	}

	started := time.Now()
	protDir := ""
	if creds != nil {
		protDir = *apiDir
	}
	prot := newProtection(protDir, time.Now)
	// IPv6 the router offers goes around FLTR; v6watch notices it.
	v6 := v6watch.New(nil)
	var v6Started time.Time // zero while not listening
	// With network -steer6, which devices get around IPv6 steering (nil
	// without it).
	var steer6 atomic.Pointer[steer6Check]
	// Devices whose replies go around ARP steering (see oneway.go).
	oneway := newOneWay(conntrack.Dump, func(ip netip.Addr) bool { return home.Contains(ip) }, func(ip netip.Addr) string {
		if mac := lookupARP(ip); mac != nil {
			return mac.String()
		}
		return ""
	}, func(ip netip.Addr, d time.Duration) error { return filter.AddSNAT4Host("fltr_network", ip, d) })
	var onewayErr string
	var lastConnDump time.Time
	// Bedtimes, by the appliance's clock and timezone only.
	bt := newBedtimes(curPol.Load, tracker.Location, func() map[string]string {
		set, err := settings.Load(c.settingsFile)
		if err != nil {
			return nil
		}
		return set.Names
	}, sink, prot)
	// Once a user's screen time is up, or they're paused, no internet at all
	// until the daily reset, not just no apps.
	bt.timeUp = func(user string, allowance time.Duration, now time.Time) string {
		g := "user:" + user
		if tracker.Usage(g, now).Paused {
			return blocklog.ReasonPaused
		}
		if tracker.Remaining(g, allowance, now) == 0 {
			return blocklog.ReasonAllowance
		}
		return ""
	}
	// VPN and proxy attempts, from network protection's blocked lookups.
	bypass := newBypassWatch(prot, func() map[string]string {
		set, err := settings.Load(c.settingsFile)
		if err != nil {
			return nil
		}
		return set.Names
	}, func(client string) (string, string) {
		ip, err := netip.ParseAddr(client)
		if err != nil {
			return "", ""
		}
		device := "ip " + ip.String()
		mac := lookupARP(ip)
		if mac != nil {
			device = "mac " + mac.String()
		}
		m, _ := curPol.Load().Match(ip, mac, "")
		return m.User, device
	})
	bypass.loc = tracker.Location
	bypass.smart = func(device string) bool { // apiSrv is set further down
		mac, ok := strings.CutPrefix(device, "mac ")
		return ok && apiSrv != nil && apiSrv.SmartHome(mac)
	}
	// Devices trying to reach many internet addresses (see scan.go).
	scanFile := ""
	if creds != nil {
		scanFile = filepath.Join(*apiDir, "scan.json")
	}
	scan := newScanWatch(prot, scanFile)
	scan.home = home.Contains
	scan.loc = tracker.Location
	scan.whose = func(ip netip.Addr) (string, string) {
		device := "ip " + ip.String()
		mac := lookupARP(ip)
		if mac != nil {
			device = "mac " + mac.String()
		}
		m, _ := curPol.Load().Match(ip, mac, "")
		return m.User, device
	}
	scan.names = func() map[string]string {
		set, err := settings.Load(c.settingsFile)
		if err != nil {
			return nil
		}
		return set.Names
	}
	scan.smart = func(mac string) bool { return apiSrv != nil && apiSrv.SmartHome(mac) }
	scan.on = func() bool {
		if !*scanAlerts {
			return false
		}
		set, err := settings.Load(c.settingsFile)
		return err != nil || !set.ThreatAlertsOff
	}
	scan.addrsOf = func(mac string) []netip.Addr {
		var out []netip.Addr
		for ip, hw := range netinfo.AllNeighbors() {
			if hw.String() == mac {
				out = append(out, ip)
			}
		}
		return out
	}
	scan.lookedUp = bw.lookedUpBy
	scan.hold = func(addrs []netip.Addr) error {
		if fw == nil {
			return nil
		}
		return fw.SetHeld(addrs)
	}
	scan.allow = func(client netip.Addr, servers []netip.Addr, d time.Duration) error {
		if fw == nil {
			return nil
		}
		return fw.AllowHeld(client, servers, d)
	}
	scan.revoke = func(client netip.Addr) error {
		if fw == nil {
			return nil
		}
		return fw.RevokeHeld(client)
	}
	scan.forget = bw.forgetClient
	// Connections with nDPI flow risks (see risk.go).
	riskFile := ""
	if creds != nil {
		riskFile = filepath.Join(*apiDir, "flow-risks.json")
	}
	risks = newRiskWatch(prot, riskFile)
	risks.home, risks.loc, risks.whose, risks.names, risks.smart = home.Contains, tracker.Location, scan.whose, scan.names, scan.smart
	risks.on = func() bool {
		if !*riskAlerts {
			return false
		}
		set, err := settings.Load(c.settingsFile)
		return err != nil || !set.ThreatAlertsOff
	}
	risks.allowed = func(mac, host string) bool {
		set, err := settings.Load(c.settingsFile)
		if err != nil {
			return false
		}
		return siteAllowed(set.Allow, host) || mac != "" && siteAllowed(set.DeviceAllow[mac], host)
	}
	risks.dga = eng.DGA
	risks.malware = ja4.malware
	// Smart home devices sending far more than usual (see upload.go).
	uploadFile := ""
	if creds != nil {
		uploadFile = filepath.Join(*apiDir, "uploads.json")
	}
	uploads := newUploadWatch(prot, uploadFile)
	uploads.loc, uploads.names = tracker.Location, scan.names
	uploads.smart = func() []string {
		if apiSrv == nil {
			return nil
		}
		return apiSrv.SmartHomeMACs()
	}
	uploads.on = func() bool {
		if !*uploadAlerts {
			return false
		}
		set, err := settings.Load(c.settingsFile)
		return err != nil || !set.ThreatAlertsOff
	}
	if sink.hourly != nil {
		bw.upload = uploads.saw
	}
	var btErr string
	var steer6Err string // the last IPv6 steering check error logged
	if *networkMode == "off" {
		prot.set(protOff)
	}
	topo := newTopology()
	// devices holds what devices say about themselves; nil (MAC address
	// vendors only) with -device-info=false.
	var devices *devinfo.Store
	if *deviceInfo {
		devices = devinfo.NewStore()
	}
	// The page's certificate, for HTTPS; without the key to decrypt it
	// (a local build), the page is HTTP only.
	var pc *pageCert
	if creds != nil && *pageAddr != "" && *pageTLS != "" && *pageCertURL != "" {
		if pc, err = newPageCert(*pageCertURL, pageCertKey, *apiDir); err != nil {
			log.Printf("page certificate: %v (FLTR's page is HTTP only)", err)
			pc = nil
		}
	}
	if creds != nil {
		name, _ := os.Hostname()
		var rh *remote.Host
		if *remoteOn {
			if rh, err = remote.New(remote.Config{
				KeyPath: filepath.Join(*apiDir, "remote.key"),
				Relays:  strings.Split(*remoteRelays, ","),
				Port:    *remotePort,
			}); err != nil {
				log.Printf("remote access: %v (off)", err)
				rh = nil
			} else {
				defer rh.Close()
			}
		}
		apiSrv = api.New(api.Config{
			Remote: rh,
			Threat: api.ThreatHooks{
				Kept:    scan.heldDevices,
				Release: scan.release,
				Expect: func(mac, kind string) {
					if kind == api.KindLargeUpload {
						uploads.expect(mac)
					} else {
						scan.expect(mac, time.Now())
					}
				},
				UploadBaselines: uploads.baselines,
				RiskKnown:       riskKey,
				ExpectRisk:      risks.expect,
				FlowRisks:       func() any { return risks.tally() },
			},
			AutoPair:     *autoPair,
			PairWindow:   *pairWindow,
			Name:         name,
			Credentials:  creds,
			SettingsPath: c.settingsFile,
			Tracker:      tracker,
			Policy:       curPol.Load,
			ProfileFile:  filepath.Join(*apiDir, "profiles.json"),
			ScreenTimeChanged: func() {
				if fw != nil {
					if err := bt.apply(fw, time.Now()); err != nil {
						log.Printf("applying bedtimes: %v", err)
					}
				}
			},
			SessionsChanged: func() {
				if _, err := setPolicy(nil); err != nil {
					log.Printf("signed-in devices: %v", err)
				}
			},
			Event: prot.notice,
			Reset: func() error {
				if err := reset.Request(*apiDir); err != nil {
					return fmt.Errorf("recording the reset: %w", err)
				}
				log.Printf("reset: the app asked for a factory reset; restarting to do it")
				resetOnce.Do(func() {
					time.AfterFunc(time.Second, func() { close(stopForReset) })
				})
				return nil
			},
			Apply: func(set *settings.Settings) error {
				p, err := setPolicy(set)
				if err == nil {
					log.Printf("app API changed settings: %s", p)
					// A bedtime set or changed takes effect now, not at the next tick.
					if fw != nil {
						if err := bt.apply(fw, time.Now()); err != nil {
							log.Printf("applying bedtimes: %v", err)
						}
					}
				}
				return err
			},
			Status: func() api.Status {
				st := api.Status{
					Version:      version,
					Mode:         fw.Mode().String(),
					FailClosed:   !*failOpen && fw.Mode() == firewall.ModeQueue,
					Protocols:    *curProtos.Load(),
					Started:      started,
					SystemUptime: systemUptime(),
					LastReset:    *lastReset.Load(),
				}
				tzMu.Lock()
				st.TimeZone, st.TimeZoneSource = tzName(tracker.Location()), tzSource
				tzMu.Unlock()
				return st
			},
			Protection: func() (api.Protection, []api.Event) {
				pr, evs := prot.report()
				// In bridge mode IPv6 crosses FLTR and is filtered: the
				// router offering it is no way around FLTR, so no warning.
				for _, d := range oneway.devices() {
					pr.OneWay = append(pr.OneWay, api.OneWayDevice{IP: d.IP.String(), MAC: d.MAC, Since: d.Since})
				}
				if r, on := v6.Report(); on && pr.State != protBridge {
					// Steering IPv6 too, only the devices that get around
					// it are a way around FLTR.
					if chk := steer6.Load(); chk != nil {
						r.Devices = slices.DeleteFunc(r.Devices, func(d v6watch.Device) bool { return !chk.aroundMAC(d.MAC) })
						on = len(r.Devices) > 0
					}
					if on {
						pr.IPv6 = ipv6Report(r)
					}
				}
				return pr, evs
			},
			Gateway:   defaultGateway,
			PageNames: pageNames,
			PageCert: func() *tls.Certificate {
				if pc == nil {
					return nil
				}
				return pc.get()
			},
			LookupMAC:  lookupARP,
			IPv4ForMAC: func(mac net.HardwareAddr) netip.Addr { return ipv4ForMAC(mac) },
			Notify:     prot.request,
			AllowFile:  filepath.Join(*apiDir, "allows.json"),
			LockFile:   filepath.Join(*apiDir, "locks.json"),
			BlockLog:   *blockLog,
			Home:       home.Contains,
			Self:       func(ip netip.Addr, mac net.HardwareAddr) bool { return isSelf(home.Addrs(), selfMACs, ip, mac) },
			DeviceInfo: devices.Lookup,
			BlockedDomains: func() map[string]int {
				if m := blockedDomains.Load(); m != nil {
					return *m
				}
				return nil
			},
			SpeedTest: speedtest.Test{}.Run,
			CheckSite: checkSite,
			HostApp:   eng.HostApp,
			Audit: func(e blocklog.Entry) {
				if err := sink.Write(e); err != nil {
					log.Printf("writing block log: %v", err)
				}
			},
			Catalog:  catalog,
			History:  sink.hist,
			Location: tracker.Location,
			SetTimeZone: func(name string) error {
				l, src := applianceLoc, applianceTZSource
				if name != "" {
					var err error
					if l, err = time.LoadLocation(name); err != nil {
						return err
					}
					src = "app"
				}
				tzMu.Lock()
				tracker.SetLocation(l)
				tzSource = src
				tzMu.Unlock()
				log.Printf("app API changed the timezone to %s", tzName(l))
				return nil
			},
			// The defaults come from -protocols; the app's choice replaces them.
			DefaultProtocols: defaultProtos,
			SetProtocols: func(list []string) error {
				ids, err := resolveProtocols(mod, strings.Join(list, ","))
				if err != nil {
					return err
				}
				if len(ids) == 0 {
					return errors.New("no protocols to block")
				}
				eng.SetProtocols(ids)
				l := slices.Clone(list)
				curProtos.Store(&l)
				setCounted(l)
				log.Printf("app API changed protocols: blocking %s", strings.Join(l, ","))
				return nil
			},
		})
		c.sessionDevices = apiSrv.SessionDevices
		if _, err := setPolicy(nil); err != nil { // with the devices signed in before a restart
			log.Printf("signed-in devices: %v", err)
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	bridge := newBridgeWatch(topo)
	bridge.routerSide = prot.routerSide
	bridge.running = prot.state
	// Network protection changed what it runs: check bridge filtering at once
	// rather than at the next tick (see bridgeWatch.running).
	bridgeKick := make(chan struct{}, 1)
	netState := func(state string) {
		prot.set(state)
		select {
		case bridgeKick <- struct{}{}:
		default:
		}
	}
	prot.heartbeat()
	if err := bridge.check(); err != nil {
		return err
	}

	opts := firewall.Options{
		Table:        *table,
		Priority:     int32(*priority),
		Queue:        uint16(*queueNum),
		Group:        uint16(*group),
		Packets:      uint64(c.maxPackets) + 8, // both directions count; leave headroom
		BlockTimeout: *blockTimeout,
		AllowTimeout: 5 * time.Minute,
		FailOpen:     *failOpen,
	}
	var capture io.Closer
	busy := newHandling(2) // one per receiver: a queue per direction, or the log
	if *mode == "log" {
		if !*failOpen {
			log.Printf("warning: log mode is passive and cannot fail closed; traffic is unfiltered while fltr is down")
		}
		fw, capture, err = startCapture(ctx, firewall.ModeLog, opts, eng, busy)
	} else {
		fw, capture, err = startCapture(ctx, firewall.ModeQueue, opts, eng, busy)
		if err != nil && *mode == "auto" {
			if !*failOpen {
				return fmt.Errorf("queue mode unavailable: %w\n"+
					"Failing closed needs queue mode (CONFIG_NFT_QUEUE). Use -mode=log or -fail-open to run without it.", err)
			}
			log.Printf("queue mode unavailable (%v); falling back to log mode", err)
			fw, capture, err = startCapture(ctx, firewall.ModeLog, opts, eng, busy)
		}
	}
	if err != nil {
		return err
	}
	liveFW.Store(fw)
	// Devices held before the restart are held again at once, not at the
	// first sweep (a minute, and only once reading connections works).
	scan.restore()
	defer func() {
		// Remove the rules before closing the receivers.
		if err := fw.Close(); err != nil {
			log.Printf("removing nftables table: %v", err)
		}
		capture.Close()
	}()

	mname := "queue (inline)"
	if fw.Mode() == firewall.ModeLog {
		mname = "log (passive)"
	}
	failure := "fail-closed"
	if *failOpen || fw.Mode() == firewall.ModeLog {
		failure = "fail-open"
	}
	if err := markReady(*readyFile, *table, fw.Mode().String()); err != nil {
		log.Printf("writing %s: %v (fltr health will fail)", *readyFile, err)
	}
	defer os.Remove(*readyFile)
	log.Printf("fltr running in %s mode, %s: %s; blocking %s", mname, failure, pol, strings.Join(activeProtos, ","))
	go newLinkWatch(log.Printf).run(ctx, time.Minute)
	if apiSrv != nil {
		if err := apiSrv.Listen(apiAddrs); err != nil {
			return err
		}
		defer apiSrv.Close()
		log.Printf("app API listening on %s (settings in %s)", apiAddrs.String(), *apiDir)
		apiSrv.ListenRemote()
		if *pageAddr != "" {
			if err := apiSrv.ListenPage(*pageAddr); err != nil {
				return err
			}
			if len(pageNames) > 0 {
				log.Printf("FLTR's page: http://%s/ (on %s; also %s)", pageNames[0], *pageAddr, strings.Join(pageNames[1:], ", "))
			}
			if pc != nil {
				if err := apiSrv.ListenPageTLS(*pageTLS); err != nil {
					return err
				}
				go pc.run(ctx)
			}
			for _, name := range pageNames {
				if !strings.HasSuffix(name, ".local") {
					continue
				}
				md := &mdns.Responder{Name: name, Addr: func() netip.Addr { return firstIPv4(home.Addrs()) }, Interface: uplinkIface, Logf: log.Printf}
				go func() {
					if err := md.Run(ctx); err != nil {
						log.Printf("mdns: %v (http://%s/ won't resolve by multicast DNS; http://%s/ and the appliance's address still work)", err, name, pageNames[0])
					}
				}()
			}
		}
		if devices != nil {
			startDeviceInfo(ctx, devices, home)
		}
		apiSrv.SyncAllows()
		if apiSrv.PairOpen() {
			log.Printf("app API: no app has paired yet, so the first phone on the home network that taps \"Find my FLTR appliance\" in the app pairs without the QR code (-auto-pair=false turns this off)")
		}
		go apiSrv.WatchPairWindow(ctx)
	}
	if c.labelsFile != "" {
		log.Printf("%d client labels from %s", lbls.Len(), c.labelsFile)
	}
	netArgs := strings.Fields(*networkArgs)
	if apiSrv != nil && !hasFlag(netArgs, "clients-file") {
		netArgs = append([]string{"-clients-file=" + filepath.Join(*apiDir, "steered.json")}, netArgs...)
	}
	if apiSrv != nil && !hasFlag(netArgs, "profile-file") {
		netArgs = append([]string{"-profile-file=" + filepath.Join(*apiDir, "profiles.json")}, netArgs...)
	}
	if apiSrv != nil && c.settingsFile != "" && !hasFlag(netArgs, "settings-file") {
		netArgs = append([]string{"-settings-file=" + c.settingsFile}, netArgs...)
	}
	if apiSrv != nil && !hasFlag(netArgs, "allow-file") {
		netArgs = append([]string{"-allow-file=" + filepath.Join(*apiDir, "allows.json")}, netArgs...)
	}
	if apiSrv != nil && !hasFlag(netArgs, "lock-file") {
		netArgs = append([]string{"-lock-file=" + filepath.Join(*apiDir, "locks.json")}, netArgs...)
	}
	if apiSrv != nil && *pageAddr != "" && len(pageNames) > 0 && !hasFlag(netArgs, "local-name") {
		netArgs = append([]string{"-local-name=" + strings.Join(pageNames, ",")}, netArgs...)
	}
	if *networkMode != "off" && !ipv6Allowed(netArgs) {
		v6Started = time.Now()
		go v6.Run(ctx, uplinkIface, log.Printf)
		if steer6On(netArgs) {
			prot.setSteer6(true)
			chk := newSteer6Check(conntrack.Dump, func(ip netip.Addr) string {
				if mac := lookupARP(ip); mac != nil {
					return mac.String()
				}
				return ""
			}, time.Now())
			// With IPv6 blocked (the app's setting), its connections are
			// rejected and never reach conntrack; network protection notes
			// their senders instead.
			chk.blocked = func() ([]netip.Addr, error) { return filter.IPv6Seen("fltr_network") }
			steer6.Store(chk)
		}
	}
	if *networkMode != "off" {
		netDone := make(chan struct{})
		go func() {
			defer close(netDone)
			logBlock := dnsBlockLogger(sink, curPol.Load)
			blocked := func(e network.BlockEvent) {
				if logBlock != nil {
					logBlock(e)
				}
				bypass.observe(e)
			}
			superviseNetwork(ctx, *networkMode == "auto", netArgs, topo, netState, blocked, func(e network.NetEvent) {
				if e.Kind == network.EventBlocklist {
					blockedDomains.Store(&e.Domains)
					return
				}
				if e.Kind == network.EventLookups {
					lookedUp(bw, sink.hourly, e, time.Now())
					if ip, err := netip.ParseAddr(e.Client); err == nil {
						var servers []netip.Addr
						for _, list := range e.Addrs {
							for _, a := range list {
								if sa, err := netip.ParseAddr(a); err == nil {
									servers = append(servers, sa)
								}
							}
						}
						scan.learned(ip, servers)
					}
					if ip, err := netip.ParseAddr(e.Client); err == nil {
						names := maps.Clone(e.Lookups)
						if names == nil { // a report with addresses only: Lookups was empty, so left out
							names = map[string]int{}
						}
						for n := range e.Addrs {
							if _, ok := names[n]; !ok {
								names[n] = 0
							}
						}
						bt.lookedUp(ip, names, time.Now())
					}
					if apiSrv != nil {
						if ip, err := netip.ParseAddr(e.Client); err == nil {
							names := slices.Collect(maps.Keys(e.Lookups))
							for n := range e.Addrs {
								if _, ok := e.Lookups[n]; !ok {
									names = append(names, n)
								}
							}
							apiSrv.LearnLookups(ip, names, time.Now())
						}
					}
					return
				}
				prot.network(e)
			})
		}()
		defer func() {
			cancel()
			<-netDone
		}()
	}

	// Metered flows from before a restart are still open; keep counting them.
	for _, f := range tracker.Flows() {
		if err := fw.Meter(f.Proto, f.Client, f.Server); err != nil {
			log.Printf("restoring metered flow %s -> %s: %v", f.Client, f.Server, err)
		}
	}
	usageTick := time.NewTicker(*usageEvery)
	defer usageTick.Stop()

	rulesMtime, labelsMtime := modTime(c.rulesFile), modTime(c.labelsFile)
	settingsMtime := modTime(c.settingsFile)
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	// Checking is cheap; keep any window without the table (e.g. after
	// another program flushes the ruleset) short.
	ensure := time.NewTicker(time.Second)
	defer ensure.Stop()
	// Sign-in: hold new devices quickly, and let them go as soon as they
	// sign in.
	signinTick := time.NewTicker(2 * time.Second)
	defer signinTick.Stop()
	var signinKick <-chan struct{}
	if apiSrv != nil {
		signinKick = apiSrv.SignInKick()
	}
	wasPaused := false
	syncSignIn := func(now time.Time) {
		if apiSrv == nil {
			return
		}
		held, peopleChanged := apiSrv.SyncSignIn()
		// Devices a parent blocked share the set: no internet at all.
		held = append(held, apiSrv.BlockedMACs()...)
		if peopleChanged {
			if _, err := setPolicy(nil); err != nil {
				log.Printf("signed-in devices: %v", err)
			}
		}
		if bt.setHeld(held) && fw != nil {
			if err := bt.apply(fw, now); err != nil {
				log.Printf("holding devices to sign in: %v", err)
			}
		}
		// The whole home paused: every device but the exempt ones, which
		// can change while it lasts (a new phone opening the app).
		paused, exempt := apiSrv.Pause()
		if fw != nil {
			// Replies too, once the router is known to be exempt.
			_, gw := defaultGateway()
			router := gw != nil && slices.ContainsFunc(exempt, func(m net.HardwareAddr) bool { return m.String() == gw.String() })
			if err := fw.SetPause(paused, exempt, router); err != nil {
				log.Printf("pausing the home: %v", err)
			}
		}
		if paused != wasPaused {
			wasPaused = paused
			if paused {
				log.Printf("home paused: no internet but for %d devices (router, the app's phones, smart home)", len(exempt))
			} else {
				log.Printf("home resumed")
			}
		}
	}
	// Every second, from this loop: that it runs, and how packet handling
	// and network protection's resolver are doing, for fltr health.
	aliveWarned := false
	reportAlive := func(now time.Time) {
		a := alive{Time: now, HandlingSince: busy.since()}
		if fw.Mode() == firewall.ModeQueue {
			a.Queues = []uint16{opts.Queue, opts.Queue + 1}
		}
		if *networkMode != "off" {
			switch prot.state() {
			case protSteering, protBridge, protManual:
				if names := splitNames(flagValue(netArgs, "local-name", "")); len(names) > 0 {
					a.DNS, a.DNSName = networkDNS(netArgs), names[0]
				}
			}
		}
		if err := writeAlive(aliveFile(*readyFile), a); err != nil && !aliveWarned {
			aliveWarned = true
			log.Printf("writing %s: %v (fltr health will fail)", aliveFile(*readyFile), err)
		}
	}
	reportAlive(time.Now())
	defer os.Remove(aliveFile(*readyFile))
	// cutUntilReset is the flows cut off until their group's allowance
	// resets, by group: let through again once it has time again (extra
	// time, resumed, a new day) rather than at the reset.
	cutUntilReset := map[string][]quota.Flow{}
	for {
		select {
		case <-ctx.Done():
			log.Printf("shutting down")
			if apiSrv != nil {
				apiSrv.SaveSeen()
			}
			return nil
		case <-stopForReset:
			log.Printf("shutting down for the factory reset")
			return nil
		case now := <-ensure.C:
			reportAlive(now)
			if reinstalled, err := fw.Ensure(); err != nil {
				log.Printf("checking nftables table: %v", err)
			} else if reinstalled {
				log.Printf("nftables table %q was removed (ruleset flush?); reinstalled", *table)
			}
		case now := <-usageTick.C:
			ms, err := fw.MeterCounters()
			if err != nil {
				log.Printf("reading allowance counters: %v", err)
				continue
			}
			counters := make(map[quota.Flow]uint64, len(ms))
			for _, m := range ms {
				counters[quota.Flow{Proto: m.Proto, Client: m.Client, Server: m.Server}] = m.Bytes
			}
			// Logged once per kind of failure, not every tick. Without it, only
			// the metered connections count.
			moved, err := bw.tick(now)
			if err != nil && err.Error() != bwErr {
				bwErr = err.Error()
				log.Printf("reading bandwidth: %v (only apps on the protocol list use up time)", err)
			} else if err == nil {
				bwErr = ""
			}
			res := tracker.Tick(now, counters, movedByGroup(moved.counted), curPol.Load().Allowance)
			if res.Reset {
				log.Printf("new day: allowances reset")
			}
			if c.verbose {
				for g, used := range res.Charged {
					log.Printf("allowance %s: used %s today", groupName(g), fmtDur(used))
				}
			}
			for g, a := range res.Exhausted {
				log.Printf("allowance %s: %s used up; no internet until %s",
					groupName(g), fmtDur(a), tracker.PeriodStart(now).AddDate(0, 0, 1).Format("Mon 15:04 MST"))
			}
			for g := range res.Paused {
				log.Printf("allowance %s: paused; no internet until %s",
					groupName(g), tracker.PeriodStart(now).AddDate(0, 0, 1).Format("Mon 15:04 MST"))
			}
			// Cut off until the allowance resets: a connection that lasts
			// isn't classified again once past its first packets.
			untilReset := tracker.PeriodStart(now).AddDate(0, 0, 1).Sub(now)
			for g, flows := range cutUntilReset {
				a, ok := curPol.Load().Allowance(g)
				if ok && tracker.Remaining(g, a, now) == 0 {
					continue // still used up or paused
				}
				for _, f := range flows {
					if err := fw.Unblock(f.Proto, f.Client, f.Server); err != nil {
						log.Printf("letting %s -> %s through again: %v", f.Client, f.Server, err)
					}
				}
				delete(cutUntilReset, g)
			}
			for _, cut := range res.Cut {
				if err := fw.BlockFor(cut.Proto, cut.Client, cut.Server, untilReset); err != nil {
					log.Printf("blocking %s -> %s: %v", cut.Client, cut.Server, err)
				} else if len(cutUntilReset[cut.Group]) < 4096 {
					cutUntilReset[cut.Group] = append(cutUntilReset[cut.Group], cut.Flow)
				}
				if err := fw.Unmeter(cut.Proto, cut.Client, cut.Server); err != nil {
					log.Printf("unmetering %s -> %s: %v", cut.Client, cut.Server, err)
				}
				// End the connection now rather than when the client next sends.
				if inj != nil {
					var err error
					if cut.Proto == 6 {
						err = inj.Nudge(cut.Server, cut.Client)
					} else {
						err = inj.Unreachable(cut.Server.Addr(), netpkt.UDP(cut.Client, cut.Server, nil))
					}
					if err != nil {
						log.Printf("ending %s -> %s: %v", cut.Client, cut.Server, err)
					}
				}
				d := engine.Decision{
					Tuple: engine.Tuple(cut.Flow), Class: cut.Info.Class, Host: cut.Info.Host, JA4: cut.Info.JA4,
					Target: true, Block: true, Rule: cut.Info.Rule, User: cut.Info.User, Group: cut.Group,
				}
				d.MAC, _ = net.ParseMAC(cut.Info.MAC)
				d.Label = labelFor(d.JA4)
				d.Allowance, _ = curPol.Load().Allowance(cut.Group)
				log.Print(formatDecision(d))
				if sink.enabled() {
					e := blockEntry(d, fw.Mode(), now)
					e.Reason = "allowance_exhausted"
					if cut.Paused {
						e.Reason = "paused"
					}
					if err := sink.Write(e); err != nil {
						log.Printf("writing block log: %v", err)
					}
				}
			}
			if sink.hourly != nil {
				bt.busy(now, moved.all)
			}
			if err := bt.apply(fw, now); err != nil && err.Error() != btErr {
				btErr = err.Error()
				log.Printf("applying bedtimes: %v", err)
			} else if err == nil {
				btErr = ""
			}
			all := tracker.ActiveAll(now, movedByGroup(moved.all), res.Charged)
			sink.tick(res, all, now)
			if res.Reset || len(res.Charged) > 0 || len(all) > 0 || len(res.Cut) > 0 || trackerDirty.Swap(false) {
				if err := tracker.Save(); err != nil {
					log.Printf("saving allowance state: %v", err)
				}
			}
		case now := <-signinTick.C:
			syncSignIn(now)
		case <-bridgeKick:
			if err := bridge.check(); err != nil {
				return err
			}
		case <-signinKick:
			syncSignIn(time.Now())
		case now := <-tick.C:
			if err := bridge.check(); err != nil {
				return err
			}
			prot.heartbeat()
			// Steering (or run with -network on, which may steer): in bridge
			// mode replies always cross the appliance, and nothing is masqueraded.
			// One read of the conntrack table a minute, for the one-way check
			// (steering only) and the scan check (any mode).
			var found []oneWayDevice
			if now.Sub(lastConnDump) >= oneWayEvery {
				lastConnDump = now
				conns, err := conntrack.Dump()
				if err != nil && err.Error() != onewayErr {
					onewayErr = err.Error()
					log.Printf("reading the conntrack table: %v", err)
				} else if err == nil {
					onewayErr = ""
					if st := prot.state(); st == protSteering || st == protManual {
						found = oneway.saw(conns, now)
					}
					scan.saw(conns, now)
				}
			}
			risks.flush(now)
			{
				for _, d := range found {
					name := d.IP.String()
					if d.MAC != "" {
						name += " (" + d.MAC + ")"
					}
					log.Printf("one-way traffic: the router sends %s's replies straight back; masquerading its IPv4", name)
					prot.notice(eventOneWay, "FLTR wasn't seeing the replies to one device ("+name+"): your router was sending them straight back, "+
						"around FLTR, so its connections weren't all filtered. FLTR now routes its traffic through itself both ways. "+
						"Port forwards on your router to it won't work while this lasts.")
				}
			}
			if !v6Started.IsZero() {
				r, on := v6.Report()
				if chk := steer6.Load(); chk != nil {
					if err := chk.update(now); err != nil && err.Error() != steer6Err {
						steer6Err = err.Error()
						log.Printf("checking IPv6 steering: %v", err)
					} else if err == nil {
						steer6Err = ""
					}
					r.Devices = chk.check(r.Devices, now)
				}
				checkIPv6(prot, r, on, now, now.Sub(v6Started))
			}
			if lastReset.Load().IsZero() {
				settleReset()
			}
			if apiSrv != nil {
				apiSrv.SyncAllows() // devices' addresses change, and allows expire
				if now.Sub(lastImpostorCheck) >= time.Minute {
					lastImpostorCheck = now
					reportImpostors(prot, apiSrv.SmartHomeImpostors(), now, tracker.Location())
				}
				apiSrv.SaveSeen() // listed for 30 days, across restarts
			}
			eng.Expire(now)
			rmt, smt := modTime(c.rulesFile), modTime(c.settingsFile)
			if !rmt.Equal(rulesMtime) || !smt.Equal(settingsMtime) {
				rulesMtime, settingsMtime = rmt, smt
				if p, err := setPolicy(nil); err != nil {
					log.Printf("reloading rules: %v (keeping previous rules)", err)
				} else {
					log.Printf("reloaded rules: %s", p)
				}
			}
			if mt := modTime(c.labelsFile); !mt.Equal(labelsMtime) {
				labelsMtime = mt
				if l, err := c.labels(); err != nil {
					log.Printf("reloading labels: %v (keeping previous labels)", err)
				} else {
					curLabels.Store(l)
					log.Printf("reloaded labels: %d client labels", l.Len())
				}
			}
		}
	}
}

func blockEntry(d engine.Decision, mode firewall.Mode, now time.Time) blocklog.Entry {
	e := blocklog.Entry{
		Time:       now.UTC(),
		Proto:      "udp",
		Client:     d.Client.Addr().String(),
		ClientPort: d.Client.Port(),
		Server:     d.Server.Addr().String(),
		ServerPort: d.Server.Port(),
		Class:      d.Class,
		Host:       d.Host,
		JA4:        d.JA4,
		Label:      d.Label,
		Mode:       mode.String(),
	}
	if d.Tuple.Proto == 6 {
		e.Proto = "tcp"
	}
	if d.MAC != nil {
		e.MAC = d.MAC.String()
	}
	e.Rule.Type, e.Rule.Value, _ = strings.Cut(d.Rule, " ")
	e.User = d.User
	e.Reason = "rule"
	if d.Allowance > 0 {
		e.Reason = "allowance_exhausted"
		e.Allowance = fmtDur(d.Allowance)
	}
	return e
}

func modTime(path string) time.Time {
	if path == "" {
		return time.Time{}
	}
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	return fi.ModTime()
}

// splitNames splits a comma-separated list of host names, lowercased and
// without a trailing dot, dropping empty and repeated ones.
func splitNames(list string) []string {
	var names []string
	for _, n := range strings.Split(list, ",") {
		n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
		if n != "" && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return names
}

// tzName names a timezone for the app: "UTC" for Go's "Local" when TZ isn't
// set.
func tzName(l *time.Location) string {
	if l == nil || l.String() == "Local" {
		if tz := os.Getenv("TZ"); tz != "" {
			return tz
		}
		return "UTC"
	}
	return l.String()
}
