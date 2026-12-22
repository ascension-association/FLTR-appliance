package main

import (
	"bytes"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ascension-association/FLTR-appliance/internal/api"
	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
	"github.com/ascension-association/FLTR-appliance/internal/firewall"
	"github.com/ascension-association/FLTR-appliance/internal/netinfo"
	"github.com/ascension-association/FLTR-appliance/internal/policy"
)

const (
	// bedtimeLogEvery is how often a device's tries during bedtime, or after
	// its user's time is up, are logged.
	bedtimeLogEvery = 15 * time.Minute
	// Night activity: a person's devices moving this much in a minute between
	// nightFrom and nightTo (appliance time) with sites that aren't
	// background services count as a minute online late at night, worth
	// telling the parent unless the person has a bedtime. A phone charging
	// overnight updates its apps and system and backs up its photos, which
	// isn't anyone online.
	nightBytes = 1 << 20
	nightFrom  = 22*time.Hour + 30*time.Minute
	nightTo    = 4*time.Hour + 30*time.Minute
)

// bedtimes keeps the firewall's bedtime sets in step with the users'
// bedtimes and screen time, by the appliance's clock and timezone only, and
// reports devices that try to go online when they can't, or are busy late at
// night without a bedtime. A user whose screen time is up for the day, or who
// is paused, gets no internet at all until the daily reset, as at bedtime.
type bedtimes struct {
	pol   func() *policy.Policy
	loc   func() *time.Location
	names func() map[string]string // device names by "mac ..." / "ip ..."
	sink  *blockSink
	prot  *protection
	// timeUp reports why user has no screen time left now
	// (blocklog.ReasonPaused or blocklog.ReasonAllowance), or "" if they
	// have some. Nil: screen time never cuts the internet.
	timeUp func(user string, allowance time.Duration, now time.Time) string

	// mu: apply runs from the usage tick and from the API, after a change.
	mu       sync.Mutex
	held     []net.HardwareAddr   // devices waiting to sign in: no internet either
	counters map[string]uint64    // per MAC, the bytes tried while cut off
	logged   map[string]time.Time // per MAC, when a try was last logged
	// sites: per device address, the sites it looked up lately that aren't
	// background services (see lookedUp); sawDNS, whether the resolver has
	// reported any lookups at all.
	sites  map[netip.Addr]map[string]siteSeen
	sawDNS bool
}

func newBedtimes(pol func() *policy.Policy, loc func() *time.Location, names func() map[string]string, sink *blockSink, prot *protection) *bedtimes {
	return &bedtimes{
		pol: pol, loc: loc, names: names, sink: sink, prot: prot,
		counters: map[string]uint64{}, logged: map[string]time.Time{},
		sites: map[netip.Addr]map[string]siteSeen{},
	}
}

// cutOff reports why u gets no internet now: blocklog.ReasonBedtime during
// their bedtime, blocklog.ReasonPaused or blocklog.ReasonAllowance once
// their screen time is up; "" if they may go online.
func (b *bedtimes) cutOff(p *policy.Policy, u policy.User, now time.Time) string {
	if bt, ok := p.Bedtime(u.Name); ok && bt.Active(now, b.loc()) {
		return blocklog.ReasonBedtime
	}
	if b.timeUp != nil {
		return b.timeUp(u.Name, u.Allowance, now)
	}
	return ""
}

// devices returns the MAC and IP addresses of the devices cut off now (see
// cutOff), with the user of each MAC address and why each user is cut off.
func (b *bedtimes) devices(now time.Time, neighbors map[netip.Addr]net.HardwareAddr) ([]net.HardwareAddr, []netip.Addr, map[string]string, map[string]string) {
	p := b.pol()
	var macs []net.HardwareAddr
	var addrs []netip.Addr
	users := map[string]string{}
	why := map[string]string{}
	for _, u := range p.Users() {
		reason := b.cutOff(p, u, now)
		if reason == "" {
			continue
		}
		why[u.Name] = reason
		for _, r := range u.Rules {
			kind, value, _ := strings.Cut(r, " ")
			switch kind {
			case "mac":
				if hw, err := net.ParseMAC(value); err == nil {
					macs = append(macs, hw)
					users[hw.String()] = u.Name
				}
			case "ip":
				// Single addresses only: a whole range isn't one person's.
				if pf, err := netip.ParsePrefix(value); err == nil && pf.IsSingleIP() {
					addrs = append(addrs, pf.Addr())
				}
			}
		}
	}
	// The devices' current addresses too, so traffic to them stops as well.
	for ip, hw := range neighbors {
		if _, ok := users[hw.String()]; ok {
			addrs = append(addrs, ip)
		}
	}
	return macs, addrs, users, why
}

// withHeld adds the devices held to sign in to the ones cut off, with
// their current addresses (so traffic to them stops as well), skipping
// those already cut off.
func withHeld(macs []net.HardwareAddr, addrs []netip.Addr, held []net.HardwareAddr, users map[string]string, neighbors map[netip.Addr]net.HardwareAddr) ([]net.HardwareAddr, []netip.Addr) {
	isHeld := map[string]bool{}
	for _, hw := range held {
		if _, ok := users[hw.String()]; !ok {
			macs = append(macs, hw)
			isHeld[hw.String()] = true
		}
	}
	for ip, hw := range neighbors {
		if isHeld[hw.String()] {
			addrs = append(addrs, ip)
		}
	}
	return macs, addrs
}

// setHeld sets the devices held to sign in, which get no internet either,
// and reports whether they changed (apply then puts them in effect).
func (b *bedtimes) setHeld(held []net.HardwareAddr) bool {
	slices.SortFunc(held, func(x, y net.HardwareAddr) int { return bytes.Compare(x, y) })
	// A device can be both waiting to sign in and blocked: once is enough.
	held = slices.CompactFunc(held, func(x, y net.HardwareAddr) bool { return bytes.Equal(x, y) })
	b.mu.Lock()
	defer b.mu.Unlock()
	if slices.EqualFunc(held, b.held, func(x, y net.HardwareAddr) bool { return bytes.Equal(x, y) }) {
		return false
	}
	b.held = held
	return true
}

// apply puts the devices cut off now into the firewall, and logs devices
// that tried to go online while cut off since the last call.
func (b *bedtimes) apply(fw *firewall.Firewall, now time.Time) error {
	if fw == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	neighbors := netinfo.AllNeighbors() // IPv6 too: traffic to those addresses stops as well
	macs, addrs, users, why := b.devices(now, neighbors)
	// Devices held to sign in share the set; they aren't logged as bedtime.
	macs, addrs = withHeld(macs, addrs, b.held, users, neighbors)
	if err := fw.SetCurfew(macs, addrs); err != nil {
		return err
	}
	counters, err := fw.CurfewCounters()
	if err != nil {
		return err
	}
	ipOf := map[string]string{}
	macOf := make(map[netip.Addr]string, len(neighbors))
	for ip, hw := range neighbors {
		if _, ok := ipOf[hw.String()]; !ok || ip.Is4() {
			ipOf[hw.String()] = ip.String() // the IPv4 address if it has one
		}
		macOf[ip] = hw.String()
	}
	b.forget(now)
	for mac, n := range counters {
		prev := b.counters[mac]
		if n < prev {
			prev = 0 // the set was refilled
		}
		if _, ok := users[mac]; !ok {
			continue // held to sign in, not cut off
		}
		if n == prev || now.Sub(b.logged[mac]) < bedtimeLogEvery {
			continue
		}
		// Only packets that come with lookups of a few sites are someone
		// trying; the rest is the device checking in by itself.
		sites, tried := b.triedSites(mac, macOf, now)
		if !tried {
			continue
		}
		b.logged[mac] = now
		e := blocklog.Entry{
			Time: now.UTC(), Proto: "any", Client: ipOf[mac], MAC: mac, Class: "Bedtime",
			User: users[mac], Reason: why[users[mac]], Sites: sites,
		}
		if len(sites) > 0 {
			e.Host = sites[0]
		}
		if e.Reason != blocklog.ReasonBedtime {
			e.Class = "Internet"
			if a, ok := b.pol().Allowance("user:" + e.User); ok {
				e.Allowance = fmtDur(a)
			}
		}
		if err := b.sink.Write(e); err != nil {
			log.Printf("writing block log: %v", err)
		}
	}
	b.counters = counters
	return nil
}

// busy is told what each device moved in the last minute with sites that
// aren't background services (from bandwidth),
// and reports a person busy online late at night when they have no
// bedtime that night: one event per person per night, which grows with how long
// they were online and on which devices.
func (b *bedtimes) busy(now time.Time, moved map[[2]string]int64) {
	if b.prot == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	loc := b.loc()
	l := now.In(loc)
	night, ok := nightOf(l)
	if !ok {
		return
	}
	evening, _ := time.ParseInLocation("2006-01-02", night, loc)
	p := b.pol()
	names := b.names()
	busy := map[string][]string{} // device names by person
	for k, n := range moved {
		user, device := k[0], k[1]
		if user == "" || n < nightBytes {
			continue
		}
		if bt, ok := p.Bedtime(user); ok {
			if _, _, tonight := bt.Night(evening.Weekday()); tonight {
				continue // bedtime blocks and reports them already
			}
		}
		busy[user] = append(busy[user], names[device]) // "" for one without a name
	}
	minute := l.Truncate(time.Minute)
	for user, devices := range busy {
		b.prot.update(eventNight, func(e api.Event) bool {
			if e.User != user || e.From == nil {
				return false
			}
			n, _ := nightOf(e.From.In(loc))
			return n == night
		}, func(e *api.Event) {
			if e.From == nil {
				e.User, e.From = user, &minute
			}
			if end := minute.Add(time.Minute); e.To == nil || end.After(*e.To) {
				e.Minutes++ // once a minute, however many devices
				e.To = &end
			}
			for _, d := range devices {
				if d != "" && !slices.Contains(e.Devices, d) {
					e.Devices = append(e.Devices, d)
				}
			}
			e.Message = nightMessage(*e, loc)
		})
	}
}

// nightOf names the night t (appliance time) falls in by its evening's date, or
// reports that t isn't late at night.
func nightOf(t time.Time) (string, bool) {
	m := time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute
	if m < nightFrom && m >= nightTo {
		return "", false
	}
	if m < nightTo {
		t = t.AddDate(0, 0, -1)
	}
	return t.Format("2006-01-02"), true
}

// nightMessage tells the parent about night activity e so far.
func nightMessage(e api.Event, loc *time.Location) string {
	from, to := e.From.In(loc), e.To.In(loc)
	msg := fmt.Sprintf("%s was online late at night for %s, between %s and %s",
		capitalize(e.User), minutes(e.Minutes),
		from.Format("3:04 PM"), to.Format("3:04 PM"))
	if e.Minutes == 1 {
		msg = fmt.Sprintf("%s was online late at night, at %s", capitalize(e.User), from.Format("3:04 PM"))
	}
	switch len(e.Devices) {
	case 0:
		return msg + "."
	case 1:
		return msg + ", on " + e.Devices[0] + "."
	default:
		return msg + ", on " + strings.Join(e.Devices[:len(e.Devices)-1], ", ") + " and " + e.Devices[len(e.Devices)-1] + "."
	}
}

func capitalize(s string) string {
	for i, r := range s {
		return string(unicode.ToUpper(r)) + s[i+len(string(r)):]
	}
	return s
}

// minutes says how long n minutes is, for the parent: "1 hour 20 minutes".
func minutes(n int) string {
	unit := func(n int, u string) string {
		if n == 1 {
			return "1 " + u
		}
		return fmt.Sprintf("%d %ss", n, u)
	}
	switch h, m := n/60, n%60; {
	case h == 0:
		return unit(m, "minute")
	case m == 0:
		return unit(h, "hour")
	default:
		return unit(h, "hour") + " " + unit(m, "minute")
	}
}
