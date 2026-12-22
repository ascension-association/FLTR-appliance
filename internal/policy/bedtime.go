package policy

import (
	"fmt"
	"time"
)

// Bedtime is the time of day when a user's devices get no internet at all,
// from From until To (time since midnight, in the appliance's timezone),
// every night unless a night of the week has its own (SetNight). To before
// From spans midnight, e.g. 22:00 to 05:00, and then the morning belongs to
// the night before: Friday's bedtime of 22:30 to 07:00 ends Saturday at 7.
type Bedtime struct {
	From, To time.Duration
	// nights are the nights with their own bedtime, by the weekday the
	// night starts on.
	nights [7]night
}

// night is one weekday's own bedtime.
type night struct {
	set      bool // the night has its own bedtime (or none, with off)
	off      bool // no bedtime that night
	from, to time.Duration
}

// ParseBedtime parses "HH:MM" times, e.g. "22:00" and "05:00".
func ParseBedtime(from, to string) (Bedtime, error) {
	f, t, err := parseSpan(from, to)
	if err != nil {
		return Bedtime{}, err
	}
	return Bedtime{From: f, To: t}, nil
}

func parseSpan(from, to string) (time.Duration, time.Duration, error) {
	f, err := time.Parse("15:04", from)
	if err != nil {
		return 0, 0, fmt.Errorf("bedtime from: want HH:MM, got %q", from)
	}
	t, err := time.Parse("15:04", to)
	if err != nil {
		return 0, 0, fmt.Errorf("bedtime to: want HH:MM, got %q", to)
	}
	if f.Equal(t) {
		return 0, 0, fmt.Errorf("bedtime: from and to are both %s", from)
	}
	return sinceMidnight(f), sinceMidnight(t), nil
}

func sinceMidnight(t time.Time) time.Duration {
	return time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute
}

// SetNight gives the night starting on day its own bedtime, "HH:MM" to
// "HH:MM", or none with off.
func (b *Bedtime) SetNight(day time.Weekday, from, to string, off bool) error {
	n := night{set: true, off: off}
	if !off {
		var err error
		if n.from, n.to, err = parseSpan(from, to); err != nil {
			return fmt.Errorf("%s: %w", DayKey(day), err)
		}
	}
	b.nights[day] = n
	return nil
}

// Night returns the bedtime of the night starting on day: ok is false when
// it has none.
func (b Bedtime) Night(day time.Weekday) (from, to time.Duration, ok bool) {
	if n := b.nights[day]; n.set {
		return n.from, n.to, !n.off
	}
	return b.From, b.To, true
}

// OwnNight reports whether the night starting on day has a bedtime of its
// own (or none, with off), unlike the other nights.
func (b Bedtime) OwnNight(day time.Weekday) (from, to time.Duration, off, own bool) {
	n := b.nights[day]
	return n.from, n.to, n.off, n.set
}

// dayKeys name the weekdays in the settings file and the API.
var dayKeys = [7]string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

// DayKey is the name of day in the settings file and the API: "mon".
func DayKey(day time.Weekday) string { return dayKeys[day] }

// ParseDay parses a DayKey.
func ParseDay(s string) (time.Weekday, error) {
	for i, k := range dayKeys {
		if k == s {
			return time.Weekday(i), nil
		}
	}
	return 0, fmt.Errorf("invalid day %q (want mon, tue, wed, thu, fri, sat or sun)", s)
}

// spans returns the bedtimes of the night before t's day, its day and the
// next, earliest first, as times.
func (b Bedtime) spans(t time.Time, loc *time.Location) [][2]time.Time {
	l := t.In(loc)
	var out [][2]time.Time
	// A time of day on a date, by the clock: on a day the clocks change,
	// 21:00 is still 21:00, not 21 hours after midnight.
	at := func(day int, clock time.Duration) time.Time {
		return time.Date(l.Year(), l.Month(), l.Day()+day, 0, int(clock/time.Minute), int(clock%time.Minute/time.Second), 0, loc)
	}
	for d := -1; d <= 1; d++ {
		from, to, ok := b.Night(at(d, 0).Weekday())
		if !ok {
			continue
		}
		end := at(d, to)
		if to < from {
			end = at(d+1, to)
		}
		out = append(out, [2]time.Time{at(d, from), end})
	}
	return out
}

// Active reports whether t, in loc, is within the bedtime. Only the appliance's
// clock and timezone count: what a device says its time is never does.
func (b Bedtime) Active(t time.Time, loc *time.Location) bool {
	for _, s := range b.spans(t, loc) {
		if !t.Before(s[0]) && t.Before(s[1]) {
			return true
		}
	}
	return false
}

// End returns when the bedtime active at t ends: when one night's bedtime
// runs into the next's, the end of the last. Outside bedtime, the end of
// the next one.
func (b Bedtime) End(t time.Time, loc *time.Location) time.Time {
	end := t
	for range 3 {
		moved := false
		for _, s := range b.spans(end, loc) {
			if !end.Before(s[0]) && end.Before(s[1]) {
				end, moved = s[1], true
			}
		}
		if !moved {
			break
		}
	}
	if end.Equal(t) {
		for _, s := range b.spans(t, loc) {
			if s[0].After(t) {
				return s[1]
			}
		}
	}
	return end
}

// String is "22:00-05:00".
func (b Bedtime) String() string { return clock(b.From) + "-" + clock(b.To) }

// FromString and ToString are the times as "HH:MM".
func (b Bedtime) FromString() string { return clock(b.From) }
func (b Bedtime) ToString() string   { return clock(b.To) }

// Clock is d since midnight as "HH:MM".
func Clock(d time.Duration) string { return clock(d) }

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
