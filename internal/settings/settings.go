// Package settings holds the configuration made through the app API, kept
// in a JSON file next to the hand-written rules file:
//
//	{"users": {"alice": {"allowance_seconds": 7200,
//	                     "devices": [{"type": "mac", "value": "aa:bb:cc:dd:ee:01"}]}}}
//
// A user's devices become rules ahead of the rules file, and their
// allowance overrides any allow= in it. Names are labels people give
// devices, keyed by rule ("mac aa:bb:cc:dd:ee:01", "ip 192.168.1.23/32");
// they don't affect filtering. Protocols, when set, replaces -protocols:
// what FLTR meters and blocks ("YouTube", or "category:SocialNetwork").
package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/atomicfile"
	"github.com/ascension-association/FLTR-appliance/internal/policy"
)

// Settings is the content of the settings file.
type Settings struct {
	Users map[string]User   `json:"users"`
	Names map[string]string `json:"names,omitempty"`
	// Protocols, if not nil, replaces the -protocols list: nDPI protocol
	// names, or "category:NAME" for a whole category.
	Protocols []string `json:"protocols,omitempty"`
	// Allow lists domains (with their subdomains) a parent allowed for
	// every device, although a domain list blocks them.
	Allow []string `json:"allow,omitempty"`
	// TimeZone, if set, replaces -timezone: an IANA name such as
	// "America/Denver", set from the parent's phone.
	TimeZone string `json:"timezone,omitempty"`
	// SignIn holds new devices with a random (private) MAC address that
	// belong to nobody at FLTR's page until someone signs in as a person
	// with their PIN, or a parent lets them in as a guest.
	SignIn bool `json:"sign_in,omitempty"`
	// Blocked lists devices, by normalized MAC address, a parent cut off
	// from the internet entirely, whoever they belong to.
	Blocked []string `json:"blocked,omitempty"`
	// AllowIPv6 lets IPv6 through on the home network, filtered like IPv4.
	// Off by default (see IPv6Blocked): IPv6 is blocked. It replaced
	// block_ipv6, which was off by default; a block_ipv6 left in the file
	// is ignored, and IPv6 stays blocked unless a parent allows it again.
	AllowIPv6 bool `json:"allow_ipv6,omitempty"`
	// SteerExclude lists devices, by IP or MAC address, network protection
	// never steers through FLTR with one cable: Wi-Fi extenders and access
	// points, another router or filter, or anything that must keep
	// talking to the router directly. They aren't protected.
	SteerExclude []string `json:"steer_exclude,omitempty"`
	// SmartHome lists devices, by normalized MAC address, a parent marked
	// as smart home gear (a thermostat, a camera, a doorbell): nobody's,
	// never held at sign-in, and shown apart from people's devices.
	SmartHome []string `json:"smart_home,omitempty"`
	// DeviceAllow lists, by a device's normalized MAC address, domains
	// (with their subdomains) a parent allowed for that device only,
	// although a domain list blocks them.
	DeviceAllow map[string][]string `json:"device_allow,omitempty"`
	// OISDSmall blocks with OISD Small, basic ads mostly, instead of OISD
	// Big, the default (ads, phishing, malware, spyware, tracking and more).
	// Only when network protection uses its default lists. It replaced
	// oisd_big (0.4.8, when Small was the default); an oisd_big left in the
	// file is ignored.
	OISDSmall bool `json:"oisd_small,omitempty"`
	// ThreatAlertsOff turns off the threat alerts (from FLTR 0.4.11: a
	// device trying to reach many addresses). They're on by default.
	ThreatAlertsOff bool `json:"threat_alerts_off,omitempty"`
	// Pause, if set, pauses the internet for the whole home (dinner time,
	// say): every device but the parents' phones, smart home devices and
	// the router. See Paused.
	Pause *Pause `json:"pause,omitempty"`
}

// Pause is a pause of the whole home's internet, from From until Until, or
// until a parent resumes it when Until is nil.
type Pause struct {
	From  time.Time  `json:"from"`
	Until *time.Time `json:"until,omitempty"`
}

// Paused returns the pause in effect at now, if any: a pause whose Until
// has passed is over, though it stays in the file until the next change.
func (s *Settings) Paused(now time.Time) (Pause, bool) {
	if s.Pause == nil || (s.Pause.Until != nil && !now.Before(*s.Pause.Until)) {
		return Pause{}, false
	}
	return *s.Pause, true
}

// NameKey is the key of a device's entry in Names, given a normalized
// value (see policy.Normalize).
func NameKey(typ, value string) string { return typ + " " + value }

// User is one user's settings.
type User struct {
	// AllowanceSeconds is the daily allowance; nil leaves it to the rules
	// file and -allowance, 0 means always blocked.
	AllowanceSeconds *int64 `json:"allowance_seconds"`
	// AllowanceDays are the days of the week ("mon" ... "sun") with an
	// allowance of their own, in seconds, over AllowanceSeconds. In a PUT,
	// left out keeps them and {} removes them.
	AllowanceDays map[string]int64 `json:"allowance_days,omitempty"`
	Devices       []Device         `json:"devices"`
	// Bedtime, if set, is when the user's devices get no internet at all,
	// in the appliance's timezone.
	Bedtime *Bedtime `json:"bedtime,omitempty"`
	// PIN, if set, lets the user sign in a new device on FLTR's page: a
	// salted hash of the 4 to 6 digits, never the digits (see HashPIN).
	PIN string `json:"pin,omitempty"`
	// Shared: not a person but a device the household shares, such as the
	// living room TV, with a bedtime and allowance of its own. It has no
	// PIN, and FLTR watches its devices for impostors as for smart home
	// devices.
	Shared bool `json:"shared,omitempty"`
}

// Bedtime is a daily time without internet, "HH:MM" to "HH:MM"; To before
// From spans midnight. Days are the nights of the week ("mon" ... "sun",
// the day the night starts) with a bedtime of their own, or none.
type Bedtime struct {
	From string                `json:"from"`
	To   string                `json:"to"`
	Days map[string]BedtimeDay `json:"days,omitempty"`
}

// BedtimeDay is one night's own bedtime, or Off for none.
type BedtimeDay struct {
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
	Off  bool   `json:"off,omitempty"`
}

// Equal reports whether b and o are the same bedtime.
func (b *Bedtime) Equal(o *Bedtime) bool {
	if b == nil || o == nil {
		return b == o
	}
	return b.From == o.From && b.To == o.To && maps.Equal(b.Days, o.Days)
}

// Policy parses the bedtime.
func (b *Bedtime) Policy() (policy.Bedtime, error) {
	bt, err := policy.ParseBedtime(b.From, b.To)
	if err != nil {
		return bt, err
	}
	for k, d := range b.Days {
		day, err := policy.ParseDay(k)
		if err != nil {
			return bt, fmt.Errorf("bedtime: %w", err)
		}
		if err := bt.SetNight(day, d.From, d.To, d.Off); err != nil {
			return bt, err
		}
	}
	return bt, nil
}

// BedtimeOf is the settings form of a policy bedtime, in canonical
// "HH:MM" form.
func BedtimeOf(bt policy.Bedtime) *Bedtime {
	out := &Bedtime{From: bt.FromString(), To: bt.ToString()}
	for d := time.Sunday; d <= time.Saturday; d++ {
		from, to, off, own := bt.OwnNight(d)
		if !own {
			continue
		}
		if out.Days == nil {
			out.Days = map[string]BedtimeDay{}
		}
		day := BedtimeDay{Off: true}
		if !off {
			day = BedtimeDay{From: policy.Clock(from), To: policy.Clock(to)}
		}
		out.Days[policy.DayKey(d)] = day
	}
	return out
}

// Device identifies one of a user's devices.
type Device struct {
	Type  string `json:"type"` // "ip" or "mac"
	Value string `json:"value"`
}

// Load reads the settings file at path. A missing file has no settings,
// and so has an empty one: only a write lost to a power cut leaves one (Save
// never does), and refusing it would keep fltr from starting and the app
// from saving new settings over it.
func Load(path string) (*Settings, error) {
	s := &Settings{Users: map[string]User{}, Names: map[string]string{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return s, nil
	}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if s.Users == nil {
		s.Users = map[string]User{}
	}
	if s.Names == nil {
		s.Names = map[string]string{}
	}
	return s, nil
}

// Save writes s to path atomically.
func (s *Settings) Save(path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return atomicfile.Write(path, append(b, '\n'), 0o600)
}

// IPv6Blocked reports whether IPv6 is blocked on the whole home network,
// the app's "Block IPv6" switch: network protection rejects the IPv6 it
// forwards (with one cable, it keeps steering IPv6 so as to reject it),
// and its resolver answers no IPv6 addresses, so devices use IPv4. It is,
// unless a parent allowed IPv6 (AllowIPv6).
func (s *Settings) IPv6Blocked() bool { return !s.AllowIPv6 }

// Clone returns a deep copy of s.
func (s *Settings) Clone() *Settings {
	c := &Settings{Users: make(map[string]User, len(s.Users)), Names: maps.Clone(s.Names), Protocols: slices.Clone(s.Protocols), Allow: slices.Clone(s.Allow), TimeZone: s.TimeZone, SignIn: s.SignIn, Blocked: slices.Clone(s.Blocked), AllowIPv6: s.AllowIPv6, SteerExclude: slices.Clone(s.SteerExclude), SmartHome: slices.Clone(s.SmartHome), OISDSmall: s.OISDSmall, ThreatAlertsOff: s.ThreatAlertsOff}
	if s.DeviceAllow != nil {
		c.DeviceAllow = make(map[string][]string, len(s.DeviceAllow))
		for mac, ds := range s.DeviceAllow {
			c.DeviceAllow[mac] = slices.Clone(ds)
		}
	}
	if s.Pause != nil {
		p := *s.Pause
		if p.Until != nil {
			u := *p.Until
			p.Until = &u
		}
		c.Pause = &p
	}
	if c.Names == nil {
		c.Names = map[string]string{}
	}
	for name, u := range s.Users {
		if u.AllowanceSeconds != nil {
			a := *u.AllowanceSeconds
			u.AllowanceSeconds = &a
		}
		u.Devices = slices.Clone(u.Devices)
		u.AllowanceDays = maps.Clone(u.AllowanceDays)
		if u.Bedtime != nil {
			bt := *u.Bedtime
			bt.Days = maps.Clone(bt.Days)
			u.Bedtime = &bt
		}
		c.Users[name] = u
	}
	return c
}

// Apply adds the settings to b: each user's devices as rules, and their
// allowance as an override.
func (s *Settings) Apply(b *policy.Builder) error {
	names := make([]string, 0, len(s.Users))
	for name := range s.Users {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		u := s.Users[name]
		if err := policy.CheckUser(name); err != nil {
			return err
		}
		for _, d := range u.Devices {
			if d.Type != "ip" && d.Type != "mac" {
				return fmt.Errorf("user %s: invalid device type %q (want ip or mac)", name, d.Type)
			}
			if err := b.Add(d.Type, d.Value, "user="+name); err != nil {
				return fmt.Errorf("user %s: %w", name, err)
			}
		}
		if u.AllowanceSeconds != nil {
			if err := b.SetAllowance(name, time.Duration(*u.AllowanceSeconds)*time.Second); err != nil {
				return err
			}
		}
		for k, secs := range u.AllowanceDays {
			day, err := policy.ParseDay(k)
			if err != nil {
				return fmt.Errorf("user %s: allowance: %w", name, err)
			}
			if err := b.SetDayAllowance(name, day, time.Duration(secs)*time.Second); err != nil {
				return err
			}
		}
		if u.Bedtime != nil {
			bt, err := u.Bedtime.Policy()
			if err != nil {
				return fmt.Errorf("user %s: %w", name, err)
			}
			if err := b.SetBedtime(name, bt); err != nil {
				return err
			}
		}
	}
	return nil
}
