package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/api"
	"github.com/ascension-association/FLTR-appliance/internal/network"
)

// eventBypass: a device looked up several VPN or proxy services in a few
// minutes, as an app trying to get around FLTR does (one event per person,
// or device, per day, updated as it goes on).
const eventBypass = "bypass_attempt"

// A device looking up bypassHits different VPN or proxy services within
// bypassWindow is trying to get around FLTR: a VPN app tries one server
// list, sign-in or fallback after another. One lookup is often just the
// phone itself (see bypassBackground).
const (
	bypassHits   = 3
	bypassWindow = 10 * time.Minute
)

// bypassBackground are listed services phones look up on their own, not a
// child trying to get around FLTR: iCloud Private Relay, and Firefox's
// check for whether to use its own encrypted DNS.
var bypassBackground = []string{"icloud.com", "apple-relay.apple.com", "use-application-dns.net"}

// bypassWatch tells the parent when a device looks like it's trying to get
// around FLTR with a VPN or proxy, from network protection's blocked
// lookups.
type bypassWatch struct {
	prot  *protection
	names func() map[string]string // device names by "mac ..." / "ip ..."
	whose func(client string) (user, device string)
	// smart, if set, reports whether device ("mac ...") is smart home gear,
	// for which such lookups suggest tampering more than a VPN app.
	smart func(device string) bool
	now   func() time.Time
	loc   func() *time.Location // the appliance's timezone, for "per day"

	mu     sync.Mutex
	recent map[string][]bypassHit // by client address
}

type bypassHit struct {
	entry string
	at    time.Time
}

func newBypassWatch(prot *protection, names func() map[string]string, whose func(string) (string, string)) *bypassWatch {
	return &bypassWatch{
		prot: prot, names: names, whose: whose, now: time.Now,
		loc: func() *time.Location { return time.Local }, recent: map[string][]bypassHit{},
	}
}

// observe takes one blocked lookup.
func (w *bypassWatch) observe(ev network.BlockEvent) {
	if w == nil || ev.Allowed || ev.Category != "VPNs & proxies" {
		return
	}
	if ev.Proxy {
		// A connection to a known anonymous proxy, with real traffic: no
		// app does that by chance, so once is enough.
		w.report(ev.Client, []string{ev.Host}, w.now())
		return
	}
	entry := ev.Entry
	if entry == "" {
		entry = ev.Host
	}
	for _, bg := range bypassBackground {
		if entry == bg || strings.HasSuffix(entry, "."+bg) {
			return
		}
	}
	now := w.now()
	w.mu.Lock()
	hits := w.recent[ev.Client][:0:0]
	for _, h := range w.recent[ev.Client] {
		if now.Sub(h.at) < bypassWindow && h.entry != entry {
			hits = append(hits, h)
		}
	}
	hits = append(hits, bypassHit{entry, now})
	w.recent[ev.Client] = hits
	if len(w.recent) > 1024 { // forget devices that went quiet
		for c, hs := range w.recent {
			if now.Sub(hs[len(hs)-1].at) >= bypassWindow {
				delete(w.recent, c)
			}
		}
	}
	w.mu.Unlock()
	if len(hits) < bypassHits {
		return
	}
	entries := make([]string, len(hits))
	for i, h := range hits {
		entries[i] = h.entry
	}
	w.report(ev.Client, entries, now)
}

// report records the attempt: one event per person (or device) per day.
func (w *bypassWatch) report(client string, entries []string, now time.Time) {
	user, device := w.whose(client)
	name := w.names()[device]
	loc := w.loc()
	day := now.In(loc).Format(time.DateOnly)
	w.prot.update(eventBypass, func(e api.Event) bool {
		if e.From == nil || e.From.In(loc).Format(time.DateOnly) != day {
			return false
		}
		if user != "" {
			return e.User == user
		}
		return e.User == "" && slices.Contains(e.Devices, deviceTitle(name, client))
	}, func(e *api.Event) {
		if e.From == nil {
			e.User, e.From = user, &now
		}
		if d := deviceTitle(name, client); !slices.Contains(e.Devices, d) {
			e.Devices = append(e.Devices, d)
		}
		for _, s := range entries {
			if !slices.Contains(e.Sites, s) {
				e.Sites = append(e.Sites, s)
			}
		}
		e.Message = bypassMessage(*e, user == "" && w.smart != nil && w.smart(device))
	})
}

// deviceTitle names a device by its name, or its address.
func deviceTitle(name, client string) string {
	if name != "" {
		return name
	}
	return client
}

func bypassMessage(e api.Event, smart bool) string {
	who := strings.Join(e.Devices, ", ")
	if e.User != "" {
		who = fmt.Sprintf("%s, on %s,", capitalize(e.User), who)
	}
	sites := e.Sites
	more := ""
	if len(sites) > 3 {
		more = fmt.Sprintf(" and %d more", len(sites)-3)
		sites = sites[:3]
	}
	if smart {
		return fmt.Sprintf("%s, a smart home device, %s VPN or proxy services (%s%s). FLTR blocked them. "+
			"Smart home devices don't usually do that, so you may want to check its settings.",
			who, bypassVerb(e.Sites), strings.Join(sites, ", "), more)
	}
	return fmt.Sprintf("%s %s VPN or proxy services (%s%s). FLTR blocked them, as it does for everyone. "+
		"Phones and apps often do this on their own, such as a built-in privacy feature, so it's usually nothing to worry about.",
		who, bypassVerb(e.Sites), strings.Join(sites, ", "), more)
}

// bypassVerb says how a device tried the services: by looking up their
// names, or by connecting to their servers (addresses, from network
// protection's anonymous proxy check).
func bypassVerb(sites []string) string {
	for _, s := range sites {
		if _, err := netip.ParseAddr(s); err == nil {
			return "connected to"
		}
	}
	return "looked up"
}
