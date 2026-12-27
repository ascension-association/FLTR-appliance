package quota

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"
	_ "time/tzdata"
)

var (
	denver, _   = time.LoadLocation("America/Denver")
	alicePhone  = Flow{6, netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("142.250.1.1:443")}
	aliceLaptop = Flow{17, netip.MustParseAddrPort("192.168.1.11:50001"), netip.MustParseAddrPort("142.250.1.2:443")}
	bobTablet   = Flow{6, netip.MustParseAddrPort("192.168.1.12:50002"), netip.MustParseAddrPort("142.250.1.1:443")}
)

func allowances(m map[string]time.Duration) func(string) (time.Duration, bool) {
	return func(g string) (time.Duration, bool) { a, ok := m[g]; return a, ok }
}

func TestPeriodStart(t *testing.T) {
	tr := New(Config{Location: denver, ResetAt: 4 * time.Hour})
	for _, tc := range []struct{ now, want string }{
		{"2026-10-12T10:00:00-06:00", "2026-10-12T04:00:00-06:00"},
		{"2026-10-12T03:59:00-06:00", "2026-10-11T04:00:00-06:00"},
		{"2026-10-12T04:00:00-06:00", "2026-10-12T04:00:00-06:00"},
		// DST ends 2026-11-01 at 02:00 MDT; the reset stays at 04:00 local.
		{"2026-11-01T12:00:00-07:00", "2026-11-01T04:00:00-07:00"},
	} {
		now, _ := time.Parse(time.RFC3339, tc.now)
		want, _ := time.Parse(time.RFC3339, tc.want)
		if got := tr.PeriodStart(now); !got.Equal(want) {
			t.Errorf("PeriodStart(%s) = %s, want %s", tc.now, got, want)
		}
	}
}

func TestChargeAndCut(t *testing.T) {
	tr := New(Config{Location: denver, Interval: time.Minute, ActiveBytes: 1000})
	allow := allowances(map[string]time.Duration{"user:alice": 3 * time.Minute, "user:bob": time.Hour})
	now := time.Date(2026, 10, 12, 15, 0, 0, 0, denver)

	tr.Track(alicePhone, "user:alice", Info{Host: "www.youtube.com"})
	tr.Track(aliceLaptop, "user:alice", Info{})
	tr.Track(bobTablet, "user:bob", Info{})

	tick := func(c map[Flow]uint64) TickResult {
		now = now.Add(time.Minute)
		return tr.Tick(now, c, nil, allow)
	}
	// Minute 1: both of alice's devices active; one minute charged (not two).
	r := tick(map[Flow]uint64{alicePhone: 600, aliceLaptop: 600, bobTablet: 10})
	if r.Charged["user:alice"] != time.Minute || len(r.Charged) != 1 {
		t.Fatalf("minute 1 charged %v, want alice 1m only (bob below threshold)", r.Charged)
	}
	// Minute 2: idle (keepalives only).
	r = tick(map[Flow]uint64{alicePhone: 700, aliceLaptop: 700, bobTablet: 20})
	if len(r.Charged) != 0 {
		t.Fatalf("minute 2 charged %v, want nothing", r.Charged)
	}
	if got := tr.Remaining("user:alice", 3*time.Minute, now); got != 2*time.Minute {
		t.Fatalf("remaining = %v, want 2m", got)
	}
	// Minutes 3-4: active; alice runs out after minute 4. The laptop flow
	// has ended (missing from counters) and is forgotten.
	tick(map[Flow]uint64{alicePhone: 5000, bobTablet: 30})
	r = tick(map[Flow]uint64{alicePhone: 9000, bobTablet: 40})
	if len(r.Cut) != 1 || r.Cut[0].Flow != alicePhone || r.Cut[0].Info.Host != "www.youtube.com" || r.Exhausted["user:alice"] != 3*time.Minute {
		t.Fatalf("minute 4: cut %+v exhausted %v, want alice's phone", r.Cut, r.Exhausted)
	}
	if got := tr.Remaining("user:alice", 3*time.Minute, now); got != 0 {
		t.Fatalf("remaining after cut = %v, want 0", got)
	}

	// Next day after midnight: reset.
	now = time.Date(2026, 10, 13, 0, 0, 30, 0, denver)
	r = tr.Tick(now, map[Flow]uint64{bobTablet: 50}, nil, allow)
	if !r.Reset || tr.Used("user:alice", now) != 0 {
		t.Errorf("after midnight: reset %v, alice used %v; want reset and 0", r.Reset, tr.Used("user:alice", now))
	}
}

func TestRemovedGroupAndShrunkAllowance(t *testing.T) {
	tr := New(Config{Interval: time.Minute, ActiveBytes: 1})
	now := time.Now()
	tr.Track(alicePhone, "user:alice", Info{})
	tr.Track(bobTablet, "user:bob", Info{})
	// alice's rule was deleted: forget her flow. bob's allowance was removed
	// (now always blocked): cut his.
	r := tr.Tick(now, map[Flow]uint64{alicePhone: 1, bobTablet: 1}, nil, allowances(map[string]time.Duration{"user:bob": 0}))
	if len(r.Cut) != 1 || r.Cut[0].Flow != bobTablet || len(tr.Flows()) != 0 {
		t.Fatalf("cut %+v, flows left %v; want bob cut, nothing tracked", r.Cut, tr.Flows())
	}
}

func TestSaveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 10, 12, 15, 0, 0, 0, denver)
	cfg := Config{Location: denver, Interval: time.Minute, ActiveBytes: 1, StatePath: path}

	tr := New(cfg)
	tr.Track(alicePhone, "user:alice", Info{Host: "www.youtube.com"})
	tr.Tick(now, map[Flow]uint64{alicePhone: 100}, nil, allowances(map[string]time.Duration{"user:alice": time.Hour}))
	if err := tr.Save(); err != nil {
		t.Fatal(err)
	}

	// Same day: use and flows are restored.
	tr2 := New(cfg)
	if err := tr2.Load(now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := tr2.Used("user:alice", now.Add(time.Hour)); got != time.Minute {
		t.Errorf("same day: used = %v, want 1m", got)
	}
	if fs := tr2.Flows(); len(fs) != 1 || fs[0] != alicePhone {
		t.Errorf("same day: flows = %v", fs)
	}

	// Next day: use is discarded.
	tr3 := New(cfg)
	if err := tr3.Load(now.Add(24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := tr3.Used("user:alice", now.Add(24*time.Hour)); got != 0 {
		t.Errorf("next day: used = %v, want 0", got)
	}
}

func TestExtraAndPause(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	tr := New(Config{Location: denver, Interval: time.Minute, ActiveBytes: 1, StatePath: path})
	allow := allowances(map[string]time.Duration{"user:alice": time.Minute, "user:bob": 0})
	now := time.Date(2026, 10, 12, 15, 0, 0, 0, denver)

	// bob has no allowance; extra time lets him in, taking it back doesn't
	// go below zero.
	if r := tr.Remaining("user:bob", 0, now); r != 0 {
		t.Fatalf("bob remaining = %v, want 0", r)
	}
	if e := tr.AddExtra("user:bob", 30*time.Minute, now); e != 30*time.Minute {
		t.Fatalf("AddExtra = %v", e)
	}
	if e := tr.AddExtra("user:bob", -time.Hour, now); e != 0 {
		t.Fatalf("AddExtra(-1h) = %v, want 0", e)
	}
	tr.AddExtra("user:alice", time.Minute, now)
	if r := tr.Remaining("user:alice", time.Minute, now); r != 2*time.Minute {
		t.Fatalf("alice remaining = %v, want 2m with extra", r)
	}

	// With extra time, alice is cut after 2 active minutes, not 1.
	tr.Track(alicePhone, "user:alice", Info{})
	now = now.Add(time.Minute)
	if r := tr.Tick(now, map[Flow]uint64{alicePhone: 10}, nil, allow); len(r.Cut) != 0 {
		t.Fatalf("minute 1 cut %v", r.Cut)
	}
	now = now.Add(time.Minute)
	if r := tr.Tick(now, map[Flow]uint64{alicePhone: 20}, nil, allow); len(r.Cut) != 1 || r.Exhausted["user:alice"] != 2*time.Minute {
		t.Fatalf("minute 2: cut %v exhausted %v, want alice cut at 2m", r.Cut, r.Exhausted)
	}

	// Pausing leaves no time and cuts open flows at the next tick.
	tr.AddExtra("user:alice", time.Hour, now)
	tr.Track(alicePhone, "user:alice", Info{})
	tr.SetPaused("user:alice", true, now)
	if r := tr.Remaining("user:alice", time.Minute, now); r != 0 {
		t.Fatalf("paused remaining = %v", r)
	}
	now = now.Add(time.Minute)
	r := tr.Tick(now, map[Flow]uint64{alicePhone: 0}, nil, allow)
	if len(r.Cut) != 1 || !r.Cut[0].Paused || !r.Paused["user:alice"] || len(r.Exhausted) != 0 {
		t.Fatalf("paused tick = %+v", r)
	}

	// Extra time and pauses survive a restart, but not the daily reset.
	if err := tr.Save(); err != nil {
		t.Fatal(err)
	}
	tr2 := New(Config{Location: denver, Interval: time.Minute, StatePath: path})
	if err := tr2.Load(now); err != nil {
		t.Fatal(err)
	}
	if u := tr2.Usage("user:alice", now); !u.Paused || u.Extra != time.Hour+time.Minute || u.Used != 2*time.Minute {
		t.Fatalf("after Load: %+v", u)
	}
	if u := tr2.Usage("user:alice", now.Add(24*time.Hour)); u != (Usage{}) {
		t.Fatalf("next day: %+v, want zero", u)
	}
}

// Changing the timezone, or the clock going back, mustn't wipe the day's use:
// a day only ends at a later day start.
func TestTimezoneChangeKeepsTheDay(t *testing.T) {
	now := time.Date(2026, 10, 12, 15, 0, 0, 0, denver) // reset at midnight Denver
	tr := New(Config{Location: denver, Interval: time.Minute, ActiveBytes: 1})
	tr.Track(alicePhone, "user:alice", Info{})
	al := allowances(map[string]time.Duration{"user:alice": time.Hour})
	tr.Tick(now, map[Flow]uint64{alicePhone: 100}, nil, al)
	if got := tr.Used("user:alice", now); got != time.Minute {
		t.Fatalf("used = %v", got)
	}

	// Honolulu's midnight comes 4 hours after Denver's: too soon for a new day.
	honolulu, _ := time.LoadLocation("Pacific/Honolulu")
	tr.SetLocation(honolulu)
	if got := tr.Used("user:alice", now.Add(time.Minute)); got != time.Minute {
		t.Errorf("after moving the timezone back: used = %v, want 1m", got)
	}
	// The clock jumping back a day changes nothing either.
	if got := tr.Used("user:alice", now.Add(-24*time.Hour)); got != time.Minute {
		t.Errorf("after the clock went back: used = %v, want 1m", got)
	}
	// Honolulu's next midnight starts a new day.
	next := time.Date(2026, 10, 13, 0, 1, 0, 0, honolulu)
	if got := tr.Used("user:alice", next); got != 0 {
		t.Errorf("next Honolulu day: used = %v, want 0", got)
	}

	// Restarting with an earlier timezone keeps the saved day too.
	path := filepath.Join(t.TempDir(), "state.json")
	tr = New(Config{Location: denver, Interval: time.Minute, ActiveBytes: 1, StatePath: path})
	tr.Track(alicePhone, "user:alice", Info{})
	tr.Tick(now, map[Flow]uint64{alicePhone: 100}, nil, al)
	tr.Save()
	tr = New(Config{Location: honolulu, Interval: time.Minute, ActiveBytes: 1, StatePath: path})
	if err := tr.Load(now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := tr.Used("user:alice", now.Add(time.Minute)); got != time.Minute {
		t.Errorf("after a restart in an earlier timezone: used = %v, want 1m", got)
	}
}

// What a group moves outside its metered flows uses up its time too.
func TestTickMoved(t *testing.T) {
	tr := New(Config{Location: denver, Interval: time.Minute, ActiveBytes: 1000})
	at := time.Date(2026, 12, 26, 15, 0, 0, 0, denver)
	const g = "user:alice"
	al := allowances(map[string]time.Duration{g: 3 * time.Minute})
	tr.Track(alicePhone, g, Info{})
	step := func(minute int, metered uint64, moved int64, want time.Duration, cut int) {
		t.Helper()
		now := at.Add(time.Duration(minute) * time.Minute)
		r := tr.Tick(now, map[Flow]uint64{alicePhone: metered}, map[string]int64{g: moved}, al)
		if got := tr.Used(g, now); got != want || len(r.Cut) != cut {
			t.Fatalf("minute %d: used %s, %d cut; want %s, %d", minute, got, len(r.Cut), want, cut)
		}
	}
	step(1, 0, 999, 0, 0)                 // too little
	step(2, 600, 600, 0, 0)               // the same bytes, counted twice
	step(3, 600, 1000, time.Minute, 0)    // browsing only
	step(4, 5600, 9000, 2*time.Minute, 0) // both: one minute
	step(5, 5600, 9000, 3*time.Minute, 1) // browsing used up the last minute
	step(6, 0, 9000, 3*time.Minute, 0)    // out of time: nothing more to use up
	if left := tr.Remaining(g, 3*time.Minute, at.Add(6*time.Minute)); left != 0 {
		t.Errorf("remaining %s, want none", left)
	}
}

func TestActiveAll(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	cfg := Config{Location: denver, Interval: time.Minute, ActiveBytes: 1000, StatePath: path}
	tr := New(cfg)
	at := time.Date(2026, 12, 24, 15, 0, 0, 0, denver)
	const g = "user:alice"
	step := func(minute int, moved int64, charged map[string]time.Duration, want time.Duration) {
		t.Helper()
		tr.ActiveAll(at.Add(time.Duration(minute)*time.Minute), map[string]int64{g: moved}, charged)
		if got := tr.Usage(g, at.Add(time.Duration(minute)*time.Minute)); got.All != want || got.Used != 0 {
			t.Fatalf("minute %d: %+v, want all %s and no use", minute, got, want)
		}
	}
	step(1, 999, nil, 0)                                                 // too little
	step(2, 1000, nil, time.Minute)                                      // active
	step(3, 0, nil, time.Minute)                                         // quiet: not yet counted
	step(8, 5000, nil, 7*time.Minute)                                    // 5 quiet minutes and this one
	step(15, 5000, nil, 8*time.Minute)                                   // 6 quiet minutes: a break
	step(16, 0, map[string]time.Duration{g: time.Minute}, 9*time.Minute) // charged by Tick
	if left := tr.Remaining(g, 5*time.Minute, at.Add(17*time.Minute)); left != 5*time.Minute {
		t.Errorf("remaining %s, want the whole allowance", left)
	}
	if err := tr.Save(); err != nil {
		t.Fatal(err)
	}
	now := at.Add(20 * time.Minute)
	tr = New(cfg)
	if err := tr.Load(now); err != nil {
		t.Fatal(err)
	}
	if got := tr.Usage(g, now).All; got != 9*time.Minute {
		t.Errorf("after a restart: %s, want 9m", got)
	}
	// A new day starts over, without a gap across the reset.
	next := time.Date(2026, 12, 25, 0, 1, 0, 0, denver)
	tr.ActiveAll(next.Add(-2*time.Minute), map[string]int64{g: 5000}, nil)
	if got := tr.ActiveAll(next, map[string]int64{g: 5000}, nil)[g]; got != time.Minute {
		t.Errorf("new day: %s, want 1m", got)
	}
}

func TestDay(t *testing.T) {
	loc, err := time.LoadLocation("America/Denver")
	if err != nil {
		t.Skip(err)
	}
	tr := New(Config{Location: loc, ResetAt: 4 * time.Hour})
	// Clocks go back on November 1, 2026: that day is 25 hours.
	start, end := tr.Day(time.Date(2026, 10, 31, 12, 0, 0, 0, loc))
	if want := time.Date(2026, 10, 31, 4, 0, 0, 0, loc); !start.Equal(want) || end.Sub(start) != 25*time.Hour {
		t.Errorf("Day = %v to %v", start, end)
	}
	// In a timezone where the day would end sooner, it still lasts 20 hours.
	tr.SetLocation(time.UTC)
	start2, end := tr.Day(time.Date(2026, 10, 31, 13, 0, 0, 0, loc))
	if !start2.Equal(start) || !end.Equal(time.Date(2026, 11, 1, 4, 0, 0, 0, time.UTC).AddDate(0, 0, 1)) {
		t.Errorf("after a move, Day = %v to %v", start2, end)
	}
}
