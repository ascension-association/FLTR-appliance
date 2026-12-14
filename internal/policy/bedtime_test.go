package policy

import (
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
