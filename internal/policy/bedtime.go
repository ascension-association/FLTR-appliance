package policy

import (
	"fmt"
	"time"
)

// Bedtime is the time of day when a user's devices get no internet at all,
// from From until To (time since midnight, in the appliance's timezone). To
// before From spans midnight, e.g. 22:00 to 05:00.
type Bedtime struct {
	From, To time.Duration
}

// ParseBedtime parses "HH:MM" times, e.g. "22:00" and "05:00".
func ParseBedtime(from, to string) (Bedtime, error) {
	f, err := time.Parse("15:04", from)
	if err != nil {
		return Bedtime{}, fmt.Errorf("bedtime from: want HH:MM, got %q", from)
	}
	t, err := time.Parse("15:04", to)
	if err != nil {
		return Bedtime{}, fmt.Errorf("bedtime to: want HH:MM, got %q", to)
	}
	b := Bedtime{From: sinceMidnight(f), To: sinceMidnight(t)}
	if b.From == b.To {
		return Bedtime{}, fmt.Errorf("bedtime: from and to are both %s", from)
	}
	return b, nil
}

func sinceMidnight(t time.Time) time.Duration {
	return time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute
}

// Active reports whether t, in loc, is within the bedtime. Only the appliance's
// clock and timezone count: what a device says its time is never does.
func (b Bedtime) Active(t time.Time, loc *time.Location) bool {
	l := t.In(loc)
	m := time.Duration(l.Hour())*time.Hour + time.Duration(l.Minute())*time.Minute
	if b.From < b.To {
		return m >= b.From && m < b.To
	}
	return m >= b.From || m < b.To
}

// End returns when the bedtime active at t ends.
func (b Bedtime) End(t time.Time, loc *time.Location) time.Time {
	l := t.In(loc)
	end := time.Date(l.Year(), l.Month(), l.Day(), 0, 0, 0, 0, loc).Add(b.To)
	if !end.After(l) {
		end = time.Date(l.Year(), l.Month(), l.Day()+1, 0, 0, 0, 0, loc).Add(b.To)
	}
	return end
}

// String is "22:00-05:00".
func (b Bedtime) String() string { return clock(b.From) + "-" + clock(b.To) }

// FromString and ToString are the times as "HH:MM".
func (b Bedtime) FromString() string { return clock(b.From) }
func (b Bedtime) ToString() string   { return clock(b.To) }

func clock(d time.Duration) string {
	return fmt.Sprintf("%02d:%02d", int(d/time.Hour), int(d%time.Hour/time.Minute))
}

// SetBedtime gives user a bedtime.
func (b *Builder) SetBedtime(user string, bt Bedtime) error {
	if err := CheckUser(user); err != nil {
		return err
	}
	if b.bedtimes == nil {
		b.bedtimes = map[string]Bedtime{}
	}
	b.bedtimes[user] = bt
	return nil
}

// Bedtime returns user's bedtime, if they have one.
func (p *Policy) Bedtime(user string) (Bedtime, bool) {
	bt, ok := p.bedtimes[user]
	return bt, ok
}
