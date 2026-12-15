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
	// bedtimeLogEvery is how often a device's tries during bedtime are logged.
	bedtimeLogEvery = 15 * time.Minute
	// Night activity: a person's devices moving this much in a minute between
	// nightFrom and nightTo (appliance time) count as a minute online late at night,
	// worth telling the parent unless the person has a bedtime. The same
	// hours as the app's default bedtime.
	nightBytes = 1 << 20
	nightFrom  = 22*time.Hour + 30*time.Minute
	nightTo    = 4*time.Hour + 30*time.Minute
)

// bedtimes keeps the firewall's bedtime sets in step with the users'
// bedtimes, by the appliance's clock and timezone only, and reports devices that
// try to go online during bedtime, or are busy late at night without one.
type bedtimes struct {
	pol   func() *policy.Policy
	loc   func() *time.Location
	names func() map[string]string // device names by "mac ..." / "ip ..."
	sink  *blockSink
	prot  *protection

	// mu: apply runs from the usage tick and from the API, after a change.
	mu       sync.Mutex
	held     []net.HardwareAddr   // devices waiting to sign in: no internet either
	counters map[string]uint64    // per MAC, the bytes tried during bedtime
	logged   map[string]time.Time // per MAC, when a try was last logged
}

func newBedtimes(pol func() *policy.Policy, loc func() *time.Location, names func() map[string]string, sink *blockSink, prot *protection) *bedtimes {
	return &bedtimes{
		pol: pol, loc: loc, names: names, sink: sink, prot: prot,
		counters: map[string]uint64{}, logged: map[string]time.Time{},
	}
}

// devices returns the MAC and IP addresses of the devices at bedtime now,
// with the user of each MAC address.
func (b *bedtimes) devices(now time.Time, neighbors map[netip.Addr]net.HardwareAddr) ([]net.HardwareAddr, []netip.Addr, map[string]string) {
	p, loc := b.pol(), b.loc()
	var macs []net.HardwareAddr
	var addrs []netip.Addr
	users := map[string]string{}
	for _, u := range p.Users() {
		bt, ok := p.Bedtime(u.Name)
		if !ok || !bt.Active(now, loc) {
			continue
		}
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
	return macs, addrs, users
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

// apply puts the devices at bedtime now into the firewall, and logs devices
// that tried to go online during bedtime since the last call.
func (b *bedtimes) apply(fw *firewall.Firewall, now time.Time) error {
	if fw == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	neighbors := netinfo.Neighbors()
	macs, addrs, users := b.devices(now, neighbors)
	// Devices held to sign in share the set; they aren't logged as bedtime.
	for _, hw := range b.held {
		if _, ok := users[hw.String()]; !ok {
			macs = append(macs, hw)
		}
	}
	if err := fw.SetCurfew(macs, addrs); err != nil {
		return err
	}
	counters, err := fw.CurfewCounters()
	if err != nil {
		return err
	}
	ipOf := map[string]string{}
	for ip, hw := range neighbors {
		ipOf[hw.String()] = ip.String()
	}
	for mac, n := range counters {
		prev := b.counters[mac]
		if n < prev {
			prev = 0 // the set was refilled
		}
		if _, ok := users[mac]; !ok {
			continue // held to sign in, not at bedtime
		}
		if n == prev || now.Sub(b.logged[mac]) < bedtimeLogEvery {
			continue
		}
		b.logged[mac] = now
		if err := b.sink.Write(blocklog.Entry{
			Time: now.UTC(), Proto: "any", Client: ipOf[mac], MAC: mac, Class: "Bedtime",
			User: users[mac], Reason: blocklog.ReasonBedtime,
		}); err != nil {
			log.Printf("writing block log: %v", err)
		}
	}
	b.counters = counters
	return nil
}

// busy is told what each device moved in the last minute (from bandwidth),
// and reports a person busy online late at night when they have no
// bedtime: one event per person per night, which grows with how long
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
	p := b.pol()
	names := b.names()
	busy := map[string][]string{} // device names by person
	for k, n := range moved {
		user, device := k[0], k[1]
		if user == "" || n < nightBytes {
			continue
		}
		if _, ok := p.Bedtime(user); ok {
			continue // bedtime blocks and reports them already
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
