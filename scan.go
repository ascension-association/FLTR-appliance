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

	"github.com/ascension-association/FLTR-appliance/internal/api"
	"github.com/ascension-association/FLTR-appliance/internal/atomicfile"
	"github.com/ascension-association/FLTR-appliance/internal/conntrack"
)

// A device that tries to connect to many internet addresses that never
// answer, or to many addresses on ports worms spread over, is how a
// taken-over camera, router or PC spreads. scanWatch counts both, each
// minute, from the one-way check's read of the conntrack table, and tells the
// parent; a smart home device doing it is also held to the addresses its
// own lookups gave it, so it keeps working with its own cloud.

// eventManyAddresses: a device tried to reach many internet addresses (one
// event per device per day, which grows with each further minute).
const eventManyAddresses = "many_addresses"

// wormPorts are TCP ports worms spread over: SSH, Telnet (and its IoT twin
// 2323), SMB, Remote Desktop, Android debugging and TR-069.
var wormPorts = map[uint16]bool{22: true, 23: true, 2323: true, 445: true, 3389: true, 5555: true, 7547: true}

// scanLimit is when a device's minute counts as scanning: this many
// different internet addresses with a TCP connection that got no answer,
// or on worm ports, in a minute, for runs minutes in a row.
type scanLimit struct{ unanswered, worm, runs int }

var (
	// Smart home devices talk to a few servers of their own.
	scanSmart = scanLimit{unanswered: 30, worm: 10, runs: 2}
	// Phones and computers: games and file sharing reach many peers, some
	// of which never answer.
	scanOther = scanLimit{unanswered: 100, worm: 30, runs: 3}
)

const (
	// scanHoldQuiet: a held device is let go after this long without a
	// minute over its limit.
	scanHoldQuiet = 24 * time.Hour
	// scanExpected: how long "That was expected" keeps a device's alerts off.
	scanExpected = 7 * 24 * time.Hour
	// scanAllow is how long an address a held device looked up stays open
	// to it, renewed while it keeps looking it up.
	scanAllow = 2 * time.Hour
)

// heldDevice is a smart home device kept to the addresses it looked up.
type heldDevice struct {
	Since    time.Time `json:"since"`
	LastOver time.Time `json:"last_over"`
}

// scanState is what's kept across restarts, in the state file.
type scanState struct {
	Held     map[string]heldDevice `json:"held,omitempty"`     // by MAC
	Expected map[string]time.Time  `json:"expected,omitempty"` // by device ("mac ..." / "ip ..."): alerts off until
}

type scanWatch struct {
	prot  *protection
	path  string // the state file; "" keeps nothing
	home  func(netip.Addr) bool
	own   func() map[netip.Addr]bool
	whose func(netip.Addr) (user, device string)
	names func() map[string]string // device names by "mac ..." / "ip ..."
	smart func(mac string) bool
	loc   func() *time.Location
	on    func() bool // threat alerts on (the app's switch)
	// addrsOf returns the current addresses of the device with this MAC;
	// lookedUp, the internet addresses a device's lookups gave it lately.
	addrsOf  func(mac string) []netip.Addr
	lookedUp func(netip.Addr) []netip.Addr
	// hold puts the held devices' addresses into the firewall; allow lets
	// one reach addresses it looked up. Nil: nothing is held.
	hold  func([]netip.Addr) error
	allow func(client netip.Addr, servers []netip.Addr, d time.Duration) error
	// revoke takes back what allow let an address reach, and forget drops
	// the lookups made from it: the address passed to another device.
	revoke func(netip.Addr) error
	forget func(netip.Addr)
	// heldBy is which held device each held address was, at the last
	// applyLocked.
	heldBy map[netip.Addr]string

	mu    sync.Mutex
	runs  map[string]int // minutes in a row over the limit, by device
	tried map[string]int // addresses tried in those minutes, by device
	state scanState
}

func newScanWatch(prot *protection, path string) *scanWatch {
	w := &scanWatch{
		prot: prot, path: path, own: ownAddrs,
		loc: func() *time.Location { return time.Local }, on: func() bool { return true },
		runs: map[string]int{}, tried: map[string]int{},
		state: scanState{Held: map[string]heldDevice{}, Expected: map[string]time.Time{}},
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
	var s scanState
	if err := json.Unmarshal(b, &s); err != nil {
		log.Printf("reading %s: %v (starting fresh)", path, err)
		return w
	}
	if s.Held != nil {
		w.state.Held = s.Held
	}
	if s.Expected != nil {
		w.state.Expected = s.Expected
	}
	return w
}

// saveLocked writes the state file. w.mu is held.
func (w *scanWatch) saveLocked() {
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

// scanTally is one device's minute.
type scanTally struct {
	user, device string
	unanswered   map[netip.Addr]bool
	worm         map[netip.Addr]bool
	ports        map[uint16]bool
	tcp, replied int
	addrs        []netip.Addr // the device's own addresses
}

// saw judges a minute's conntrack table, conns, seen at now.
func (w *scanWatch) saw(conns []conntrack.Conn, now time.Time) {
	if w == nil {
		return
	}
	own := w.own()
	per := map[string]*scanTally{}
	byAddr := map[netip.Addr]*scanTally{}
	for _, c := range conns {
		client, server := c.Client.Addr().Unmap(), c.Server.Addr().Unmap()
		if c.Proto != 6 || own[client] || !w.home(client) || !internet(server) {
			continue
		}
		t := byAddr[client]
		if t == nil {
			user, device := w.whose(client)
			if t = per[device]; t == nil {
				t = &scanTally{user: user, device: device, unanswered: map[netip.Addr]bool{},
					worm: map[netip.Addr]bool{}, ports: map[uint16]bool{}}
				per[device] = t
			}
			t.addrs = append(t.addrs, client)
			byAddr[client] = t
		}
		t.tcp++
		if c.BytesIn > 0 {
			t.replied++
		} else {
			t.unanswered[server] = true
		}
		if p := c.Server.Port(); wormPorts[p] {
			t.worm[server] = true
			t.ports[p] = true
		}
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	changed := false
	for mac, h := range w.state.Held {
		if now.Sub(h.LastOver) >= scanHoldQuiet {
			delete(w.state.Held, mac)
			changed = true
			log.Printf("letting %s reach any address again: %s without trying many", mac, scanHoldQuiet)
		}
	}
	for d, until := range w.state.Expected {
		if !now.Before(until) {
			delete(w.state.Expected, d)
			changed = true
		}
	}
	for device, t := range per {
		mac, isMAC := strings.CutPrefix(device, "mac ")
		smart := isMAC && w.smart != nil && w.smart(mac)
		lim := scanOther
		if smart {
			lim = scanSmart
		}
		// No answer to any connection at all is the router sending the
		// replies around FLTR (see oneway.go), not a device scanning.
		over := t.replied > 0 && (len(t.unanswered) >= lim.unanswered || len(t.worm) >= lim.worm)
		if !over {
			delete(w.runs, device)
			delete(w.tried, device)
			continue
		}
		w.runs[device]++
		tried := len(t.unanswered)
		for a := range t.worm {
			if !t.unanswered[a] {
				tried++
			}
		}
		w.tried[device] += tried
		if h, ok := w.state.Held[mac]; ok && isMAC {
			h.LastOver = now
			w.state.Held[mac] = h
			changed = true
		}
		if w.runs[device] < lim.runs || !w.on() {
			continue
		}
		if until, ok := w.state.Expected[device]; ok && now.Before(until) {
			continue
		}
		held := false
		if smart && w.hold != nil {
			if _, ok := w.state.Held[mac]; !ok {
				w.state.Held[mac] = heldDevice{Since: now, LastOver: now}
				changed = true
				log.Printf("%s, a smart home device, tried to reach many addresses: keeping it to the addresses it looks up", mac)
			}
			held = true
		}
		// The first report counts the run so far; later ones, each minute.
		minutes, addrs := 1, tried
		if w.runs[device] == lim.runs {
			minutes, addrs = lim.runs, w.tried[device]
		}
		w.report(t, minutes, addrs, held, smart, now)
	}
	for device := range w.runs {
		if per[device] == nil {
			delete(w.runs, device)
			delete(w.tried, device)
		}
	}
	if changed {
		w.saveLocked()
	}
	w.applyLocked()
}

// report records a device's minutes over its limit: one event per device
// per day. w.mu is held.
func (w *scanWatch) report(t *scanTally, minutes, addrs int, held, smart bool, now time.Time) {
	name := ""
	if w.names != nil {
		name = w.names()[t.device]
	}
	title := deviceTitle(name, t.addrs[0].String())
	mac, _ := strings.CutPrefix(t.device, "mac ")
	if mac == t.device {
		mac = ""
	}
	loc := w.loc()
	day := now.In(loc).Format(time.DateOnly)
	w.prot.update(eventManyAddresses, func(e api.Event) bool {
		return e.From != nil && e.From.In(loc).Format(time.DateOnly) == day && e.Device == t.device
	}, func(e *api.Event) {
		if e.From == nil {
			from := now.Add(-time.Duration(minutes-1) * time.Minute)
			e.User, e.From, e.Device, e.MAC = t.user, &from, t.device, mac
			e.Devices = []string{title}
		}
		to := now
		e.To = &to
		e.Minutes += minutes
		e.Addresses += addrs
		for p := range t.ports {
			if !slices.Contains(e.Ports, int(p)) {
				e.Ports = append(e.Ports, int(p))
			}
		}
		slices.Sort(e.Ports)
		e.Held = e.Held || held
		e.Message = scanMessage(*e, smart)
	})
}

// scanMessage tells the parent about e: what was seen, then what to do.
func scanMessage(e api.Event, smart bool) string {
	who := strings.Join(e.Devices, ", ")
	if e.User != "" && !smart {
		who = fmt.Sprintf("%s's %s", capitalize(e.User), who)
	}
	seen := fmt.Sprintf("%s tried to reach %d addresses on the internet in %s", who, e.Addresses, minutes(e.Minutes))
	if smart {
		msg := seen + ", which ordinary smart home devices don't do."
		if e.Held {
			msg += " FLTR is keeping it to its usual sites."
		}
		return msg + " Check it for updates, or reset it."
	}
	return seen + ". This can be a game or a file-sharing app, or something unwanted on it."
}

// restore puts the held devices saved before a restart into the firewall,
// as soon as it's installed.
func (w *scanWatch) restore() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.state.Held) > 0 {
		w.applyLocked()
	}
}

// applyLocked puts the held devices into the firewall, and lets each reach
// what it looked up. w.mu is held.
func (w *scanWatch) applyLocked() {
	if w.hold == nil || w.addrsOf == nil {
		return
	}
	var addrs []netip.Addr
	by := map[netip.Addr]string{}
	for mac := range w.state.Held {
		for _, a := range w.addrsOf(mac) {
			by[a] = mac
			if was, ok := w.heldBy[a]; ok && was != mac {
				// Another held device has this address now: what the
				// last one looked up isn't this one's.
				if w.revoke != nil {
					if err := w.revoke(a); err != nil {
						log.Printf("taking back what held device %s could reach at %s: %v", was, a, err)
					}
				}
				if w.forget != nil {
					w.forget(a)
				}
			}
			addrs = append(addrs, a)
			if w.lookedUp != nil && w.allow != nil {
				if err := w.allow(a, w.lookedUp(a), scanAllow); err != nil {
					log.Printf("letting held device %s reach its sites: %v", mac, err)
				}
			}
		}
	}
	if err := w.hold(addrs); err != nil {
		log.Printf("holding devices: %v", err)
	}
	w.heldBy = by
}

// learned lets a held device reach the addresses its lookups just gave it,
// at once (lookups arrive once a minute).
func (w *scanWatch) learned(client netip.Addr, servers []netip.Addr) {
	if w == nil || w.allow == nil || w.addrsOf == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for mac := range w.state.Held {
		if slices.Contains(w.addrsOf(mac), client.Unmap()) {
			if err := w.allow(client, servers, scanAllow); err != nil {
				log.Printf("letting held device %s reach its sites: %v", mac, err)
			}
			return
		}
	}
}

// heldDevices returns the held devices by MAC, and since when.
func (w *scanWatch) heldDevices() map[string]time.Time {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make(map[string]time.Time, len(w.state.Held))
	for mac, h := range w.state.Held {
		out[mac] = h.Since
	}
	return out
}

// release lets a held device reach any address again, reporting whether it
// was held.
func (w *scanWatch) release(mac string) bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.state.Held[mac]; !ok {
		return false
	}
	delete(w.state.Held, mac)
	w.saveLocked()
	w.applyLocked()
	return true
}

// expect turns the device's alerts off for scanExpected ("That was
// expected"), and lets it go if it's held.
func (w *scanWatch) expect(mac string, now time.Time) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.state.Expected["mac "+mac] = now.Add(scanExpected)
	delete(w.state.Held, mac)
	delete(w.runs, "mac "+mac)
	delete(w.tried, "mac "+mac)
	w.saveLocked()
	w.applyLocked()
}
