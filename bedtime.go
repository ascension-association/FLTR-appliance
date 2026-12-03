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

	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
	"github.com/ascension-association/FLTR-appliance/internal/firewall"
	"github.com/ascension-association/FLTR-appliance/internal/netinfo"
	"github.com/ascension-association/FLTR-appliance/internal/policy"
)

const (
	// bedtimeLogEvery is how often a device's tries during bedtime are logged.
	bedtimeLogEvery = 15 * time.Minute
	// Night activity: a person's device moving this much in a minute between
	// nightFrom and nightTo (box time) is worth telling the parent, once a
	// night per device, unless the person has a bedtime.
	nightBytes = 1 << 20
	nightFrom  = 22 * time.Hour
	nightTo    = 5 * time.Hour
)

// bedtimes keeps the firewall's bedtime sets in step with the users'
// bedtimes, by the box's clock and timezone only, and reports devices that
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
	night    map[string]string    // per device, the night it was reported
}

func newBedtimes(pol func() *policy.Policy, loc func() *time.Location, names func() map[string]string, sink *blockSink, prot *protection) *bedtimes {
	return &bedtimes{
		pol: pol, loc: loc, names: names, sink: sink, prot: prot,
		counters: map[string]uint64{}, logged: map[string]time.Time{}, night: map[string]string{},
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
// and reports a person's device busy late at night when they have no
// bedtime.
func (b *bedtimes) busy(now time.Time, moved map[[2]string]int64) {
	if b.prot == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	loc := b.loc()
	l := now.In(loc)
	m := time.Duration(l.Hour())*time.Hour + time.Duration(l.Minute())*time.Minute
	if m < nightFrom && m >= nightTo {
		return
	}
	// The night is named by its evening.
	evening := l
	if m < nightTo {
		evening = l.AddDate(0, 0, -1)
	}
	night := evening.Format("2006-01-02")
	p := b.pol()
	for k, n := range moved {
		user, device := k[0], k[1]
		if user == "" || n < nightBytes || b.night[device] == night {
			continue
		}
		if _, ok := p.Bedtime(user); ok {
			continue // bedtime blocks and reports them already
		}
		b.night[device] = night
		name := b.names()[device]
		if name == "" {
			name = "a device"
		}
		b.prot.notice(eventNight, fmt.Sprintf("%s's %s was busy online at %s (%s in a minute). Want to set a bedtime?",
			capitalize(user), name, l.Format("3:04 PM"), sizeOf(n)))
	}
}

func capitalize(s string) string {
	for i, r := range s {
		return string(unicode.ToUpper(r)) + s[i+len(string(r)):]
	}
	return s
}

func sizeOf(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.0f MB", float64(n)/(1<<20))
	default:
		return fmt.Sprintf("%d KB", n>>10)
	}
}
