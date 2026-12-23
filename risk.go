package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/ascension-association/FLTR-appliance/internal/api"
	"github.com/ascension-association/FLTR-appliance/internal/atomicfile"
	"github.com/ascension-association/FLTR-appliance/internal/engine"
	"github.com/ascension-association/FLTR-appliance/internal/ja4list"
	"github.com/ascension-association/FLTR-appliance/internal/ndpi"
)

// nDPI marks a flow with risks it finds in the first packets FLTR already
// classifies: a request with a known exploit pattern, a password sent
// without encryption, a machine-made host name. riskWatch tells the parent
// about the few that are rare at home and mean something, and only counts
// the rest (GET /flow-risks), to learn which are quiet enough to alert on
// later.

// eventRiskyConnection: a device's connection had one of the alerting flow
// risks (one event per device, risk and day, which grows with new sites).
const eventRiskyConnection = "risky_connection"

// flowRisk is a flow risk FLTR watches, by the name the API uses.
type flowRisk struct {
	key   string
	risk  ndpi.Risk
	alert bool // tell the parent; otherwise only counted
	// ja4: not an nDPI risk but the client's JA4 fingerprint on FLTR's
	// list of known malware (testing: of security testing tools).
	ja4, testing bool
}

var flowRisks = []flowRisk{
	{key: "known_malware", alert: true, ja4: true},
	{key: "testing_tool", alert: true, ja4: true, testing: true},
	{key: "possible_exploit", risk: ndpi.RiskPossibleExploit, alert: true},
	{key: "clear_text_password", risk: ndpi.RiskClearTextPassword, alert: true},
	{key: "dga_domain", risk: ndpi.RiskDGADomain, alert: true},
	{key: "malicious_fingerprint", risk: ndpi.RiskMaliciousJA4, alert: false},
	{key: "malware_host", risk: ndpi.RiskMalwareHostContacted, alert: false},
	{key: "binary_transfer", risk: ndpi.RiskBinaryTransfer, alert: false},
	{key: "self_signed_certificate", risk: ndpi.RiskSelfSignedCert, alert: false},
	{key: "expired_certificate", risk: ndpi.RiskExpiredCert, alert: false},
	{key: "non_standard_port", risk: ndpi.RiskNonStandardPort, alert: false},
}

var watchedRisks = func() ndpi.Risks {
	var s ndpi.Risks
	for _, r := range flowRisks {
		if !r.ja4 {
			s |= ndpi.Of(r.risk)
		}
	}
	return s
}()

const (
	// riskSites is how many sites a risky_connection event names at most.
	riskSites = 10
	// riskRecent is how many recent flows GET /flow-risks keeps per risk.
	riskRecent = 20
	// riskSaveEvery spaces out writes of the state file.
	riskSaveEvery = time.Minute
)

// RiskSeen is one flow with a risk, for GET /flow-risks.
type RiskSeen struct {
	Time   time.Time `json:"time"`
	Device string    `json:"device"`
	Host   string    `json:"host,omitempty"`
	Server string    `json:"server"`
	Class  string    `json:"class,omitempty"`
}

// RiskTally counts the flows with one risk.
type RiskTally struct {
	Risk   string     `json:"risk"`
	Name   string     `json:"name"`   // nDPI's description
	Alerts bool       `json:"alerts"` // the parent is told
	Count  int        `json:"count"`
	First  time.Time  `json:"first"`
	Last   time.Time  `json:"last"`
	Recent []RiskSeen `json:"recent"` // newest last
}

// riskState is what's kept across restarts, in the state file.
type riskState struct {
	// Expected: by device ("mac ..."), the "risk site" pairs a parent said
	// were expected, which never alert again.
	Expected map[string][]string   `json:"expected,omitempty"`
	Tally    map[string]*RiskTally `json:"tally,omitempty"`
}

type riskWatch struct {
	prot  *protection
	path  string // the state file; "" keeps nothing
	home  func(netip.Addr) bool
	whose func(netip.Addr) (user, device string)
	names func() map[string]string
	smart func(mac string) bool
	loc   func() *time.Location
	on    func() bool // threat alerts on
	// allowed reports whether a parent allowed host, everywhere or on the
	// device with this MAC ("" if unknown).
	allowed func(mac, host string) bool
	// dga is nDPI's machine-made name check (nil: trust the flow's risk).
	dga func(string) bool
	// malware looks a JA4 fingerprint up on the known malware list.
	malware func(ja4 string) (ja4list.Entry, bool)

	mu    sync.Mutex
	state riskState
	dirty bool
	saved time.Time
}

func newRiskWatch(prot *protection, path string) *riskWatch {
	w := &riskWatch{
		prot: prot, path: path,
		loc: func() *time.Location { return time.Local }, on: func() bool { return true },
		state: riskState{Expected: map[string][]string{}, Tally: map[string]*RiskTally{}},
	}
	if path == "" {
		return w
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("reading %s: %v", path, err)
		}
		return w
	}
	var s riskState
	if err := json.Unmarshal(b, &s); err != nil {
		log.Printf("reading %s: %v (starting fresh)", path, err)
		return w
	}
	if s.Expected != nil {
		w.state.Expected = s.Expected
	}
	if s.Tally != nil {
		w.state.Tally = s.Tally
	}
	return w
}

// noted takes in a classified flow.
func (w *riskWatch) noted(d engine.Decision, now time.Time) {
	if w == nil {
		return
	}
	var sw ja4list.Entry
	known := false
	if d.JA4 != "" && w.malware != nil {
		sw, known = w.malware(d.JA4)
	}
	if d.Risk&watchedRisks == 0 && !known {
		return
	}
	client, server := d.Client.Addr().Unmap(), d.Server.Addr().Unmap()
	if w.home != nil && !w.home(client) || !internet(server) {
		return
	}
	risks := d.Risk & watchedRisks
	host := strings.TrimSuffix(strings.ToLower(d.Host), ".")
	if risks.Has(ndpi.RiskDGADomain) && !w.madeUp(host) {
		risks &^= ndpi.Of(ndpi.RiskDGADomain)
	}
	if risks == 0 && !known {
		return
	}
	user, device := w.whose(client)
	site := host
	if site == "" {
		site = server.String()
	}
	mac, _ := strings.CutPrefix(device, "mac ")
	if mac == device {
		mac = ""
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	var alert []flowRisk
	for _, r := range flowRisks {
		if r.ja4 && !(known && sw.Testing == r.testing) || !r.ja4 && !risks.Has(r.risk) {
			continue
		}
		t := w.state.Tally[r.key]
		if t == nil {
			t = &RiskTally{Risk: r.key, Name: r.risk.String(), First: now}
			w.state.Tally[r.key] = t
			log.Printf("first flow with risk %q: %s -> %s (%s)", r.key, device, site, d.Class)
		}
		t.Alerts = r.alert
		t.Count++
		t.Last = now
		t.Recent = append(t.Recent, RiskSeen{Time: now, Device: device, Host: host, Server: d.Server.String(), Class: d.Class})
		if len(t.Recent) > riskRecent {
			t.Recent = slices.Delete(t.Recent, 0, len(t.Recent)-riskRecent)
		}
		w.dirty = true
		if r.alert && !slices.Contains(w.state.Expected[device], r.key+" "+site) {
			alert = append(alert, r)
		}
	}
	if len(alert) == 0 || !w.on() || w.allowed != nil && host != "" && w.allowed(mac, host) {
		return
	}
	name := ""
	if w.names != nil {
		name = w.names()[device]
	}
	title := deviceTitle(name, client.String())
	smart := mac != "" && w.smart != nil && w.smart(mac)
	loc := w.loc()
	day := now.In(loc).Format(time.DateOnly)
	for _, r := range alert {
		w.prot.update(eventRiskyConnection, func(e api.Event) bool {
			return e.From != nil && e.From.In(loc).Format(time.DateOnly) == day && e.Device == device &&
				slices.Equal(e.Risks, []string{r.key})
		}, func(e *api.Event) {
			if e.From == nil {
				from := now
				e.User, e.From, e.Device, e.MAC = user, &from, device, mac
				e.Devices = []string{title}
				e.Risks = []string{r.key}
			}
			to := now
			e.To = &to
			if !slices.Contains(e.Sites, site) && len(e.Sites) < riskSites {
				e.Sites = append(e.Sites, site)
			}
			if r.ja4 && !slices.Contains(e.Software, sw.Name()) {
				e.Software = append(e.Software, sw.Name())
			}
			e.Message = riskMessage(*e, smart)
		})
	}
}

// madeUp double-checks nDPI's machine-made name risk on the name's
// registered domain: a random-looking label under a big cloud's domain
// (a storage account, say) is someone's ordinary service, while malware
// registers made-up domains of its own.
func (w *riskWatch) madeUp(host string) bool {
	if host == "" || w.dga == nil {
		return host != ""
	}
	// Under a private suffix of the Public Suffix List (a cloud's or a
	// service's domain, like blob.core.windows.net), the name is an
	// account there.
	if suffix, icann := publicsuffix.PublicSuffix(host); !icann && strings.Contains(suffix, ".") {
		return false
	}
	reg, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return true
	}
	if knownNames[reg] {
		return false
	}
	return reg == host || w.dga(reg)
}

// knownNames are well-known companies' domains that nDPI's heuristic takes
// for machine-made, for letter pairs rare in words ("vz" in myvzw.com).
// They're picked by hand from the most visited sites it's wrong about, each
// checked by its registration; popular alone isn't enough, as malware's
// own names are among them.
var knownNames = func() map[string]bool {
	m := map[string]bool{}
	for _, d := range strings.Fields(`
		abqjournal.com amxrtb.com amzndns.com amzndns.net bbqguys.com
		bcbstx.com brightspotcdn.com cjponyparts.com emxdgt.com jdoqocy.com
		jfklibrary.org jlcpcb.com jnjmedtech.com jtvnw.net jvckenwood.com
		jwpltx.com keywordseverywhere.com kqzyfj.com lgbtqnation.com
		lvvwd.com mozgcp.net msftconnecttest.com mxpnl.com
		myqdevice.com myqnapcloud.com myvzw.com myworkdayjobs.com
		myzyxel.com mzstatic.com nflxvideo.net noozhawk.com pcbway.com
		samsungqbe.com sportscardspro.com stardewvalleywiki.com tjmaxx.com
		tkqlhce.com vwvortex.com vzconnect.com vzwdm.com
		wvgazettemail.com wxwidgets.org zx2c4.com
	`) {
		m[d] = true
	}
	return m
}()

// riskMessage tells the parent about e: what was seen, then what to do.
func riskMessage(e api.Event, smart bool) string {
	who := strings.Join(e.Devices, ", ")
	if e.User != "" && !smart {
		who = fmt.Sprintf("%s's %s", capitalize(e.User), who)
	}
	sites := e.Sites
	more := ""
	if len(sites) > 3 {
		more = fmt.Sprintf(" and %d more", len(sites)-3)
		sites = sites[:3]
	}
	where := strings.Join(sites, ", ") + more
	risk := ""
	if len(e.Risks) > 0 {
		risk = e.Risks[0]
	}
	switch risk {
	case "possible_exploit":
		msg := fmt.Sprintf("%s sent %s a request that matches a known exploit pattern.", who, where)
		if smart {
			return msg + " Ordinary smart home devices don't send these. Check it for updates, or reset it."
		}
		return msg + " This can be a security testing tool, or something unwanted on it. If nobody was testing, check it for updates and unfamiliar apps."
	case "clear_text_password":
		return fmt.Sprintf("%s sent a password to %s without encryption, so it could be read along the way.", who, where) +
			" If it has a setting for a secure connection, turn it on, and change that password."
	case "dga_domain":
		msg := fmt.Sprintf("%s connected to %s, a machine-made name of the kind unwanted software uses to find its server.", who, where)
		if smart {
			return msg + " Check it for updates, or reset it."
		}
		return msg + " Some apps and ad services use names like this too. If you don't recognize it, check it for unfamiliar apps."
	case "known_malware":
		msg := fmt.Sprintf("%s connected to %s the way %s does: FLTR's lists have its fingerprint as unwanted software.", who, where, strings.Join(e.Software, " or "))
		if smart {
			return msg + " Check it for updates, or reset it."
		}
		return msg + " Ordinary programs match these now and then. Check it for unfamiliar apps, and run its security scan."
	case "testing_tool":
		return fmt.Sprintf("%s connected to %s the way %s does, a security testing tool.", who, where, strings.Join(e.Software, " or ")) +
			" That can be someone's IT or security work. If nobody using it does that, check it for unfamiliar apps."
	}
	return fmt.Sprintf("%s made an unusual connection to %s.", who, where)
}

// flush writes the state file if it changed, at most every riskSaveEvery.
func (w *riskWatch) flush(now time.Time) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.dirty && now.Sub(w.saved) >= riskSaveEvery {
		w.saveLocked(now)
	}
}

// saveLocked writes the state file. w.mu is held.
func (w *riskWatch) saveLocked(now time.Time) {
	w.dirty, w.saved = false, now
	if w.path == "" {
		return
	}
	b, err := json.Marshal(w.state)
	if err == nil {
		err = atomicfile.Write(w.path, b, 0o600)
	}
	if err != nil {
		log.Printf("saving %s: %v", w.path, err)
	}
}

// expect stops risk's alerts for these sites on the device with this MAC
// ("That was expected").
func (w *riskWatch) expect(mac, risk string, sites []string) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	device := "mac " + mac
	for _, s := range sites {
		pair := risk + " " + strings.ToLower(s)
		if !slices.Contains(w.state.Expected[device], pair) {
			w.state.Expected[device] = append(w.state.Expected[device], pair)
		}
	}
	w.saveLocked(time.Now())
}

// tally returns the counts, in flowRisks order.
func (w *riskWatch) tally() []RiskTally {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	out := []RiskTally{}
	for _, r := range flowRisks {
		if t := w.state.Tally[r.key]; t != nil {
			c := *t
			c.Recent = slices.Clone(t.Recent)
			out = append(out, c)
		}
	}
	return out
}

// riskKey reports whether key names an alerting flow risk.
func riskKey(key string) bool {
	return slices.ContainsFunc(flowRisks, func(r flowRisk) bool { return r.key == key && r.alert })
}

// siteAllowed reports whether host is one of domains or under one.
func siteAllowed(domains []string, host string) bool {
	for _, d := range domains {
		d = strings.TrimSuffix(strings.ToLower(d), ".")
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}
