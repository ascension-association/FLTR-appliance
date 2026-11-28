package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/api"
)

func kinds(evs []api.Event) string {
	var k []string
	for _, e := range evs {
		k = append(k, e.Kind)
	}
	return strings.Join(k, ",")
}

func TestProtectionEvents(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	p := newProtection(dir, clock)

	p.set(protSteering) // starting up: no event
	p.set(protSteering)
	p.routerSide(bridgeState{})
	p.routerSide(bridgeState{}) // once until bridge mode
	p.set(protBridge)
	p.routerSide(bridgeState{})
	p.set(protSteering)
	p.set(protWaiting)
	st, evs := p.report()
	if st.State != protWaiting || !strings.Contains(st.Message, "isn't protecting") {
		t.Errorf("state = %+v", st)
	}
	// Newest first.
	if got, want := kinds(evs), "waiting,steering,router_side,bridge,router_side"; got != want {
		t.Errorf("events = %s, want %s", got, want)
	}
	if !strings.Contains(evs[0].Message, "stopped protecting") || evs[0].ID != 5 {
		t.Errorf("newest event = %+v", evs[0])
	}

	// Events survive a restart, and IDs keep increasing.
	p2 := newProtection(dir, clock)
	p2.set(protWaiting) // never placed since this start
	_, evs = p2.report()
	if got := kinds(evs); got != "waiting,waiting,steering,router_side,bridge,router_side" {
		t.Errorf("after restart, events = %s", got)
	}
	if evs[0].ID != 6 || strings.Contains(evs[0].Message, "stopped") {
		t.Errorf("first event after restart = %+v", evs[0])
	}
}

func TestProtectionOffline(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	p := newProtection(dir, clock)
	p.heartbeat()
	now = now.Add(30 * time.Second)
	p.heartbeat() // too soon to rewrite
	if b, _ := os.ReadFile(filepath.Join(dir, "alive")); strings.TrimSpace(string(b)) != "2026-11-28T12:00:00Z" {
		t.Errorf("alive = %q", b)
	}

	// Restarted for an update: no event.
	now = now.Add(2 * time.Minute)
	p = newProtection(dir, clock)
	p.heartbeat()
	if _, evs := p.report(); len(evs) != 0 {
		t.Errorf("after a quick restart, events = %s", kinds(evs))
	}

	// Unplugged for two hours; at boot the clock isn't set yet.
	off := now
	now = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	p = newProtection(dir, clock)
	p.heartbeat()
	if _, evs := p.report(); len(evs) != 0 {
		t.Errorf("with the clock behind, events = %s", kinds(evs))
	}
	now = off.Add(2 * time.Hour)
	p.heartbeat()
	_, evs := p.report()
	if len(evs) != 1 || evs[0].Kind != eventOffline || !strings.Contains(evs[0].Message, "about 2 hours") ||
		!evs[0].From.Equal(off) || !evs[0].To.Equal(now) {
		t.Fatalf("events = %+v", evs)
	}
	p.heartbeat()
	if _, evs := p.report(); len(evs) != 1 {
		t.Errorf("reported the time off %d times", len(evs))
	}
}

func TestRoughly(t *testing.T) {
	for d, want := range map[time.Duration]string{
		20 * time.Second: "about 1 minute",
		7 * time.Minute:  "about 7 minutes",
		90 * time.Minute: "about 2 hours",
		26 * time.Hour:   "about 26 hours",
		75 * time.Hour:   "about 3 days",
		61 * time.Minute: "about 1 hour",
	} {
		if got := roughly(d); got != want {
			t.Errorf("roughly(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestProtectionRequest(t *testing.T) {
	p := newProtection("", time.Now)
	p.request("Alice asks to unblock bet365.com", "abc123")
	_, evs := p.report()
	if len(evs) != 1 || evs[0].Kind != eventRequest || evs[0].RequestID != "abc123" || evs[0].Message != "Alice asks to unblock bet365.com" {
		t.Errorf("events = %+v", evs)
	}
}
