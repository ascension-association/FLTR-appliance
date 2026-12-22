package policy

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestBedtime(t *testing.T) {
	phoenix, _ := time.LoadLocation("America/Phoenix")
	bt, err := ParseBedtime("22:00", "05:00")
	if err != nil || bt.String() != "22:00-05:00" {
		t.Fatalf("ParseBedtime = %v, %v", bt, err)
	}
	at := func(h, m int) time.Time { return time.Date(2026, 11, 28, h, m, 0, 0, phoenix) }
	for _, c := range []struct {
		h, m int
		want bool
	}{{21, 59, false}, {22, 0, true}, {23, 30, true}, {0, 0, true}, {4, 59, true}, {5, 0, false}, {12, 0, false}} {
		if got := bt.Active(at(c.h, c.m), phoenix); got != c.want {
			t.Errorf("%02d:%02d active = %v, want %v", c.h, c.m, got, c.want)
		}
	}
	// The appliance's timezone decides, whatever the instant is called elsewhere:
	// 22:30 in Phoenix is 05:30 UTC, outside a UTC reading of 22:00-05:00.
	if !bt.Active(at(22, 30).UTC(), phoenix) {
		t.Error("an instant written in UTC was judged by UTC, not the appliance's timezone")
	}
	if end := bt.End(at(23, 0), phoenix); !end.Equal(time.Date(2026, 11, 29, 5, 0, 0, 0, phoenix)) {
		t.Errorf("End = %v", end)
	}
	day, _ := ParseBedtime("13:00", "15:00")
	if !day.Active(at(14, 0), phoenix) || day.Active(at(16, 0), phoenix) {
		t.Error("a daytime span")
	}
	for _, bad := range [][2]string{{"22:00", "22:00"}, {"25:00", "05:00"}, {"10pm", "05:00"}} {
		if _, err := ParseBedtime(bad[0], bad[1]); err == nil {
			t.Errorf("ParseBedtime(%q, %q) accepted", bad[0], bad[1])
		}
	}
	var b Builder
	b.Add("mac", "aa:bb:cc:dd:ee:01", "user=alice")
	b.SetBedtime("alice", bt)
	if got, ok := b.Policy().Bedtime("alice"); !ok || got != bt {
		t.Error("the policy lost the bedtime")
	}
}

// Each night of the week can have its own bedtime, or none; a night's
// morning belongs to it.
func TestBedtimeNights(t *testing.T) {
	phoenix, _ := time.LoadLocation("America/Phoenix")
	bt, _ := ParseBedtime("21:00", "06:00")
	if err := bt.SetNight(time.Friday, "22:30", "08:00", false); err != nil {
		t.Fatal(err)
	}
	if err := bt.SetNight(time.Saturday, "", "", true); err != nil {
		t.Fatal(err)
	}
	if err := bt.SetNight(time.Sunday, "22:00", "22:00", false); err == nil {
		t.Error("a night from 22:00 to 22:00 was accepted")
	}
	// 2026-12-18 is a Friday.
	at := func(day, h, m int) time.Time { return time.Date(2026, 12, day, h, m, 0, 0, phoenix) }
	for _, c := range []struct {
		t    time.Time
		want bool
	}{
		{at(17, 21, 0), true},   // Thursday night, every night's bedtime
		{at(18, 5, 59), true},   // Friday morning: Thursday night's
		{at(18, 6, 0), false},   // over
		{at(18, 21, 30), false}, // Friday night starts later
		{at(18, 22, 30), true},
		{at(19, 7, 59), true}, // Saturday morning: Friday night's, until 8
		{at(19, 8, 0), false},
		{at(19, 23, 0), false}, // no bedtime Saturday night
		{at(20, 3, 0), false},
		{at(20, 21, 0), true}, // Sunday night: every night's again
	} {
		if got := bt.Active(c.t, phoenix); got != c.want {
			t.Errorf("%s active = %v, want %v", c.t.Format("Mon 15:04"), got, c.want)
		}
	}
	if end := bt.End(at(18, 23, 0), phoenix); !end.Equal(at(19, 8, 0)) {
		t.Errorf("Friday night ends %v, want Saturday 8:00", end)
	}
	if from, to, ok := bt.Night(time.Friday); !ok || Clock(from) != "22:30" || Clock(to) != "08:00" {
		t.Errorf("Friday night = %v %v %v", from, to, ok)
	}
	if _, _, ok := bt.Night(time.Saturday); ok {
		t.Error("Saturday night has a bedtime")
	}
	if _, _, _, own := bt.OwnNight(time.Monday); own {
		t.Error("Monday night has its own bedtime")
	}
	// A morning bedtime that runs into the night's: End is the last.
	run, _ := ParseBedtime("21:00", "06:00")
	run.SetNight(time.Friday, "05:00", "09:00", false)
	if end := run.End(at(18, 5, 30), phoenix); !end.Equal(at(18, 9, 0)) {
		t.Errorf("End = %v, want Friday 9:00", end)
	}
}

func TestDayAllowance(t *testing.T) {
	var b Builder
	b.Add("mac", "aa:bb:cc:dd:ee:01", "user=alice")
	b.SetAllowance("alice", 2*time.Hour)
	b.SetDayAllowance("alice", time.Saturday, 3*time.Hour)
	b.SetDayAllowance("alice", time.Sunday, 3*time.Hour)
	if err := b.SetDayAllowance("alice", time.Monday, 25*time.Hour); err == nil {
		t.Error("25 hours accepted")
	}
	today := time.Friday
	b.SetToday(func() time.Weekday { return today })
	p := b.Policy()
	mac, _ := net.ParseMAC("aa:bb:cc:dd:ee:01")
	check := func(want time.Duration) {
		t.Helper()
		m, _ := p.Match(netip.MustParseAddr("192.168.1.10"), mac, "")
		a, _ := p.Allowance("user:alice")
		if m.Allowance != want || a != want || p.Users()[0].Allowance != want {
			t.Errorf("on %s: match %v, allowance %v, users %v; want %v", today, m.Allowance, a, p.Users()[0].Allowance, want)
		}
	}
	check(2 * time.Hour)
	today = time.Saturday
	check(3 * time.Hour)
	week, own := p.DayAllowances("alice")
	if !own || week[time.Friday] != 2*time.Hour || week[time.Sunday] != 3*time.Hour {
		t.Errorf("week = %v, %v", week, own)
	}
}

// On the days the clocks change, bedtime still starts and ends at the times
// on the clock, not that many hours after midnight.
func TestBedtimeClockChange(t *testing.T) {
	denver, err := time.LoadLocation("America/Denver")
	if err != nil {
		t.Skip(err)
	}
	bt, err := ParseBedtime("21:00", "07:00")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		day, h, m int
		want      bool
	}{
		// Spring forward, March 14, 2027: a 23-hour day.
		{14, 6, 59, true}, {14, 7, 0, false}, {14, 20, 59, false}, {14, 21, 0, true},
		// Fall back, November 7, 2027: a 25-hour day.
		{107, 6, 59, true}, {107, 7, 0, false}, {107, 20, 59, false}, {107, 21, 0, true},
	} {
		month, day := time.March, c.day
		if c.day > 100 {
			month, day = time.November, c.day-100
		}
		when := time.Date(2027, month, day, c.h, c.m, 0, 0, denver)
		if got := bt.Active(when, denver); got != c.want {
			t.Errorf("%s active = %v, want %v", when.Format("Jan 2 15:04 MST"), got, c.want)
		}
	}
}
