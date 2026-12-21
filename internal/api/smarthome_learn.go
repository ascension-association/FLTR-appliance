package api

import (
	"bytes"
	"encoding/json"
	"log"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/ascension-association/FLTR-appliance/internal/atomicfile"
	"github.com/ascension-association/FLTR-appliance/internal/filter"
	"github.com/ascension-association/FLTR-appliance/internal/policy"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// What FLTR learns about each smart home device, so that copying its MAC
// address gets a teenager nowhere:
//
//   - For a week after it's marked (learnFor), the sites it looks up. After
//     that it's locked to them (and to sites a parent allows): anything else
//     it looks up is blocked (see filter.DeviceLocks). One held for
//     reaching many addresses (ThreatHooks.Kept) in its learning week is
//     locked at once to the sites learned so far, and learns no more until
//     it's let go: a taken-over device can't add the sites it wants.
//   - What it says about itself on the network (DHCP fingerprint, host
//     name, OS), from the first time FLTR hears it. Many devices say more
//     than one thing (a TV asks for its network settings one way from
//     standby and another when it's on), so for the learning week every
//     way it's heard is learned, without an alert. After that, something
//     using its address that says otherwise is likely another device
//     posing as it: SmartHomeImpostors reports it, for an alert. A parent
//     saying it's really the device adds what it said to what's learned.

const (
	learnFor        = 7 * 24 * time.Hour
	maxLearnedSites = 200 // per device
	maxKnownPins    = 8   // other ways a device was heard as itself, per device
)

// alwaysForSmartHome are domains a locked device may always look up: time
// servers, which a device whose clock is off can't do without.
var alwaysForSmartHome = []string{"ntp.org", "time.google.com", "time.apple.com", "time.windows.com"}

// smartState is one smart home device's learning and identity.
type smartState struct {
	Marked  time.Time `json:"marked"`
	Learned []string  `json:"learned,omitempty"` // registrable domains, sorted
	// Pin is what the device said about itself when FLTR first heard it,
	// and Known the other ways it was heard as itself: in its learning
	// week, or when a parent said it's really the device.
	Pin   *smartPin  `json:"pin,omitempty"`
	Known []smartPin `json:"known,omitempty"`
	// Impostor: what matched none of them, and when, until the device is
	// heard as itself again or a parent says it's really the device (PUT
	// /smart-home/{mac} again, or PUT /devices/{mac}/trust).
	Impostor *smartPin `json:"impostor,omitempty"`
}

type smartPin struct {
	DHCPParams string    `json:"dhcp_params,omitempty"`
	DHCPVendor string    `json:"dhcp_vendor,omitempty"`
	Hostname   string    `json:"hostname,omitempty"`
	OS         string    `json:"os,omitempty"`
	At         time.Time `json:"at"`
}

func (p *smartPin) empty() bool {
	return p.DHCPParams == "" && p.DHCPVendor == "" && p.Hostname == "" && p.OS == ""
}

// differs says how now differs from p, in words ("reports itself as
// Android"), or "" if nothing both know about disagrees.
func (p *smartPin) differs(now smartPin) string {
	switch {
	case p.OS != "" && now.OS != "" && !strings.EqualFold(p.OS, now.OS):
		return "reports itself as " + now.OS + ", not " + p.OS
	case p.Hostname != "" && now.Hostname != "" && !strings.EqualFold(p.Hostname, now.Hostname):
		return "calls itself " + now.Hostname + ", not " + p.Hostname
	case p.DHCPVendor != "" && now.DHCPVendor != "" && p.DHCPVendor != now.DHCPVendor:
		return "reports itself as " + now.DHCPVendor + ", not " + p.DHCPVendor
	case p.DHCPParams != "" && now.DHCPParams != "" && p.DHCPParams != now.DHCPParams:
		return "asks for its network settings differently from before"
	}
	return ""
}

// differs says how now differs from what d was heard saying (its Pin, in
// words), or "" if it matches its Pin or another way it was heard as itself.
func (d *smartState) differs(now smartPin) string {
	how := d.Pin.differs(now)
	if how == "" {
		return ""
	}
	for _, k := range d.Known {
		if k.differs(now) == "" {
			return ""
		}
	}
	return how
}

// know adds p to the ways d was heard as itself.
func (d *smartState) know(p smartPin) {
	if d.Pin == nil {
		d.Pin = &p
		return
	}
	if len(d.Known) >= maxKnownPins {
		d.Known = d.Known[1:] // the oldest goes
	}
	d.Known = append(d.Known, p)
}

// accept takes what d's impostor said as d itself: a parent said it's
// really the device.
func (d *smartState) accept() bool {
	if d.Impostor == nil {
		return false
	}
	d.know(*d.Impostor)
	d.Impostor = nil
	return true
}

type smartStore struct {
	path string

	mu       sync.Mutex
	devs     map[string]*smartState // by normalized MAC
	lastLock []byte
}

func newSmartStore(path string) *smartStore {
	st := &smartStore{path: path, devs: map[string]*smartState{}}
	if path == "" {
		return st
	}
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &st.devs); err != nil || st.devs == nil {
			log.Printf("api: %s: %v (starting over)", path, err)
			st.devs = map[string]*smartState{}
		}
	}
	return st
}

// saveLocked writes the store. The caller holds st.mu.
func (st *smartStore) saveLocked() {
	if st.path == "" {
		return
	}
	b, err := json.Marshal(st.devs)
	if err == nil {
		err = atomicfile.Write(st.path, b, 0o600)
	}
	if err != nil {
		log.Printf("api: saving %s: %v", st.path, err)
	}
}

// marked starts learning about mac, newly marked as smart home gear; marked
// again, it takes what it last heard as the device (a parent said it's
// really the device), keeping what it learned.
func (st *smartStore) marked(mac string, now time.Time) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if d := st.devs[mac]; d != nil {
		d.accept()
	} else {
		st.devs[mac] = &smartState{Marked: now}
	}
	st.saveLocked()
}

// unmarked forgets mac.
func (st *smartStore) unmarked(mac string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if _, ok := st.devs[mac]; ok {
		delete(st.devs, mac)
		st.saveLocked()
	}
}

// get returns a copy of mac's state.
func (st *smartStore) get(mac string) (smartState, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	d := st.devs[mac]
	if d == nil {
		return smartState{}, false
	}
	c := *d
	c.Learned = slices.Clone(d.Learned)
	return c, true
}

// lockFrom is when a device marked at marked is locked, if it learned
// anything by then: one that learned nothing (it was off all week) keeps
// learning rather than lose the internet.
func lockFrom(d smartState) time.Time { return d.Marked.Add(learnFor) }

// locked reports whether d is locked to its learned sites: past its
// learning week, or held (see ThreatHooks.Kept) before then.
func locked(d smartState, now time.Time, held bool) bool {
	return len(d.Learned) > 0 && (held || !now.Before(lockFrom(d)))
}

// heldMACs are the devices held to the addresses they looked up, by MAC
// (none without threat alerts). Called without st.mu held.
func (s *Server) heldMACs() map[string]time.Time {
	if s.cfg.Threat.Kept == nil {
		return nil
	}
	return s.cfg.Threat.Kept()
}

// registrable is name's registrable domain under the ICANN suffixes
// ("ring.com" for "fw.ring.com"), or name itself if it has none. Private
// suffixes such as execute-api.us-east-1.amazonaws.com are ignored: a
// device moved to another of its cloud's endpoints would be locked out.
func registrable(name string) string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	labels := strings.Split(name, ".")
	suffix := 0 // labels in the longest ICANN suffix
	for k := 1; k <= len(labels); k++ {
		d := strings.Join(labels[len(labels)-k:], ".")
		if ps, icann := publicsuffix.PublicSuffix(d); icann && ps == d {
			suffix = k
		}
	}
	if suffix == 0 || suffix >= len(labels) {
		return name
	}
	return strings.Join(labels[len(labels)-suffix-1:], ".")
}

// LearnLookups records the sites a device looked up (network protection's
// lookups event), if it's a smart home device still learning them.
func (s *Server) LearnLookups(client netip.Addr, names []string, now time.Time) {
	if len(names) == 0 {
		return
	}
	hw := s.deviceMAC(client.Unmap())
	if hw == nil {
		return
	}
	mac := hw.String()
	if !slices.Contains(s.smartHomeSet(), mac) {
		return
	}
	_, held := s.heldMACs()[mac]
	st := s.smart
	st.mu.Lock()
	defer st.mu.Unlock()
	d := st.devs[mac]
	if d == nil {
		// Marked before FLTR kept this (or the file was lost): learn from now.
		d = &smartState{Marked: now}
		st.devs[mac] = d
	}
	if held || locked(*d, now, false) {
		return
	}
	changed := false
	for _, n := range names {
		r := registrable(n)
		if r == "" || strings.HasSuffix(r, ".arpa") || strings.HasSuffix(r, ".local") || len(d.Learned) >= maxLearnedSites {
			continue
		}
		if i, found := slices.BinarySearch(d.Learned, r); !found {
			d.Learned = slices.Insert(d.Learned, i, r)
			changed = true
		}
	}
	if changed {
		st.saveLocked()
	}
}

// syncLocks writes the locks for network protection: every smart home
// device past its learning week or held in it, with its addresses and the sites it may
// look up. Called from SyncAllows.
func (s *Server) syncLocks(set *settings.Settings, current map[string]string) {
	if s.cfg.LockFile == "" {
		return
	}
	now := s.cfg.Now()
	held := s.heldMACs()
	st := s.smart
	st.mu.Lock()
	defer st.mu.Unlock()
	var locks []filter.DeviceLock
	for _, mac := range set.SmartHome {
		d := st.devs[mac]
		_, h := held[mac]
		if d == nil || !locked(*d, now, h) {
			continue
		}
		lk := filter.DeviceLock{MAC: mac}
		lk.Domains = append(lk.Domains, d.Learned...)
		lk.Domains = append(lk.Domains, set.DeviceAllow[mac]...)
		lk.Domains = append(lk.Domains, set.Allow...)
		lk.Domains = append(lk.Domains, alwaysForSmartHome...)
		slices.Sort(lk.Domains)
		lk.Domains = slices.Compact(lk.Domains)
		if ip, err := netip.ParseAddr(current[mac]); err == nil {
			lk.Clients = append(lk.Clients, ip)
		}
		if s.cfg.IPv4ForMAC != nil {
			if hw, err := net.ParseMAC(mac); err == nil {
				if v4 := s.cfg.IPv4ForMAC(hw); v4.IsValid() && !slices.Contains(lk.Clients, v4) {
					lk.Clients = append(lk.Clients, v4)
				}
			}
		}
		locks = append(locks, lk)
	}
	b, _ := json.Marshal(locks)
	if bytes.Equal(b, st.lastLock) {
		return
	}
	if err := filter.WriteDeviceLocks(s.cfg.LockFile, locks); err != nil {
		log.Printf("api: writing %s: %v", s.cfg.LockFile, err)
		return
	}
	st.lastLock = b
}

// Impostor is a smart home or shared device's address used by something
// that says different things about itself: likely another device posing as
// it.
type Impostor struct {
	MAC    string
	Name   string // given in the app, or ""
	How    string // e.g. "reports itself as Android, not Linux"
	Shared string // the shared device (user) it belongs to; "" for smart home gear
}

// watched are the devices checked for impostors: smart home gear and shared
// devices, by MAC address, with the shared device (user) each belongs to.
func watched(set *settings.Settings) map[string]string {
	w := map[string]string{}
	for _, mac := range set.SmartHome {
		w[mac] = ""
	}
	for name, u := range set.Users {
		if !u.Shared {
			continue
		}
		for _, d := range u.Devices {
			if d.Type == "mac" {
				w[d.Value] = name
			}
		}
	}
	return w
}

// trust takes what FLTR last heard mac's impostor say as mac itself, after
// a parent said it's really the device.
func (st *smartStore) trust(mac string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if d := st.devs[mac]; d != nil && d.accept() {
		st.saveLocked()
	}
}

// SmartHomeImpostors checks what each smart home device says about itself
// against what it first said, and returns those that disagree (each until a
// parent says it's really the device). fltr calls it now and then, for
// alerts.
func (s *Server) SmartHomeImpostors() []Impostor {
	if s.cfg.DeviceInfo == nil || s.cfg.SettingsPath == "" {
		return nil
	}
	set, err := settings.Load(s.cfg.SettingsPath)
	if err != nil {
		return nil
	}
	watch := watched(set)
	if len(watch) == 0 {
		return nil
	}
	now := s.cfg.Now()
	var out []Impostor
	st := s.smart
	st.mu.Lock()
	defer st.mu.Unlock()
	changed := false
	for _, mac := range slices.Sorted(maps.Keys(watch)) {
		hw, err := net.ParseMAC(mac)
		if err != nil {
			continue
		}
		var ip netip.Addr
		if s.cfg.IPv4ForMAC != nil {
			ip = s.cfg.IPv4ForMAC(hw)
		}
		info := s.cfg.DeviceInfo(hw, ip)
		cur := smartPin{DHCPParams: info.DHCPParams, DHCPVendor: info.DHCPVendor, Hostname: info.Hostname, OS: info.OS, At: now}
		if cur.empty() {
			continue
		}
		d := st.devs[mac]
		if d == nil {
			// Marked is when FLTR started watching; it only matters to
			// smart home gear, which learns from then.
			d = &smartState{Marked: now}
			st.devs[mac] = d
			changed = true
		}
		if d.Pin == nil {
			d.Pin = &cur
			changed = true
			continue
		}
		how := d.differs(cur)
		if how != "" && now.Before(d.Marked.Add(learnFor)) {
			// Still learning: another way the device says who it is.
			d.know(cur)
			d.Impostor = nil
			changed = true
			continue
		}
		if how == "" {
			if d.Impostor != nil { // the device itself was heard again
				d.Impostor = nil
				changed = true
			}
			continue
		}
		if d.Impostor == nil {
			d.Impostor = &cur
			changed = true
		}
		out = append(out, Impostor{MAC: mac, Name: deviceName(set.Names, "", mac), How: how, Shared: watch[mac]})
	}
	if changed {
		st.saveLocked()
	}
	return out
}

// smartHomeInfo fills in a smart home device's learning and lock, and
// whether a smart home or shared device may have an impostor, for GET
// /devices.
func (s *Server) smartHomeInfo(d *Device, set *settings.Settings) {
	mac, err := policy.Normalize("mac", d.MAC)
	if err != nil {
		return
	}
	_, watch := watched(set)[mac]
	_, held := s.heldMACs()[mac]
	st, ok := s.smart.get(mac)
	d.Impostor = ok && watch && st.Impostor != nil
	if !slices.Contains(set.SmartHome, mac) {
		return
	}
	d.SmartHome = true
	if ok {
		from := lockFrom(st)
		d.LockFrom = &from
		d.Locked = locked(st, s.cfg.Now(), held)
		d.LearnedSites = st.Learned
	}
}
