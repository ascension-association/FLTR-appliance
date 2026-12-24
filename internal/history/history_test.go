package history

import (
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
)

func TestHourlyAndRead(t *testing.T) {
	l, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := NewHourly(l)
	at := time.Date(2026, 11, 30, 23, 10, 0, 0, time.UTC) // the last hour of November
	alice := blocklog.Entry{Time: at, Client: "192.168.1.10", MAC: "aa:bb:cc:dd:ee:01", User: "alice"}
	for _, e := range []blocklog.Entry{
		withReason(alice, "allowance_exhausted", "TLS.YouTube", ""),
		withReason(alice, "allowance_exhausted", "QUIC.YouTube", ""),
		withReason(alice, "blocklist", "DNS", "Gambling"),
		withReason(alice, "allowed", "DNS", "Gambling"),
		withReason(alice, "change", "", ""), // changes go in with Change, not here
	} {
		h.Block(e)
	}
	h.Bytes("alice", "mac aa:bb:cc:dd:ee:01", "googlevideo.com", 900, at)
	h.Bytes("alice", "mac aa:bb:cc:dd:ee:01", "roblox.com", 100, at)
	h.Bytes("alice", "mac aa:bb:cc:dd:ee:01", "googlevideo.com", 1000, at.Add(time.Minute))
	h.Used("alice", 10*time.Minute, at)
	h.Used("alice", 25*time.Minute, at.Add(20*time.Minute))
	// An hour still running isn't written.
	if err := h.Flush(at.Add(30 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	if es, _ := l.Read(time.Time{}, at.Add(48*time.Hour), "", 100); len(es) != 0 {
		t.Fatalf("wrote an unfinished hour: %+v", es)
	}
	// The next hour (in December) starts: November's last hour is written.
	h.Used("alice", 30*time.Minute, at.Add(time.Hour))
	h.All("alice", 40*time.Minute, at)
	if err := h.Flush(at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := l.Append(Entry{Type: TypeChange, Time: at.Add(70 * time.Minute), Client: "192.168.1.5", Change: "allowlist_add", Host: "school.example"}); err != nil {
		t.Fatal(err)
	}
	es, err := l.Read(time.Time{}, at.Add(48*time.Hour), "", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 3 {
		t.Fatalf("entries = %+v", es)
	}
	dev, use, ch := es[0], es[1], es[2]
	if es[0].Device == "" {
		dev, use = es[1], es[0]
	}
	if dev.Device != "mac aa:bb:cc:dd:ee:01" || dev.User != "alice" || dev.Blocks["allowance_exhausted"] != 2 || dev.Blocks["blocklist"] != 1 ||
		dev.Apps["YouTube"] != 2 || dev.Categories["Gambling"] != 1 || dev.Allowed != 1 || !dev.Time.Equal(at.Truncate(time.Hour)) ||
		dev.Bytes != 2000 || len(dev.TopDomains) != 2 || dev.TopDomains[0] != (DomainBytes{"googlevideo.com", 1900}) {
		t.Errorf("device hour = %+v", dev)
	}
	if use.User != "alice" || use.UsedSeconds != 25*60 || use.UsedTodaySeconds != 25*60 || use.AllSeconds != 40*60 || use.AllTodaySeconds != 40*60 {
		t.Errorf("use hour = %+v", use)
	}
	if ch.Type != TypeChange || ch.Host != "school.example" {
		t.Errorf("change = %+v", ch)
	}
	// By type, and from a time: only December's change.
	if es, _ := l.Read(at.Add(time.Hour), at.Add(48*time.Hour), TypeChange, 100); len(es) != 1 {
		t.Errorf("changes in December = %+v", es)
	}
}

func withReason(e blocklog.Entry, reason, class, category string) blocklog.Entry {
	e.Reason, e.Class, e.Category = reason, class, category
	return e
}

func TestTopDomainsKeepsTenAndSumsTheRest(t *testing.T) {
	m := map[string]int64{}
	for i := 0; i < 15; i++ {
		m[string(rune('a'+i))+".example"] = int64(100 - i)
	}
	got := top(m)
	if len(got) != 11 || got[0].Domain != "a.example" || got[10].Domain != "other" || got[10].Bytes != 86+87+88+89+90 {
		t.Errorf("top = %+v", got)
	}
}

func TestLongest(t *testing.T) {
	sites := map[string]int64{"a.com": 5, "b.com": 50, "c.com": 20, "d.com": 20}
	got := longest(sites, 2)
	if len(got) != 2 || got["b.com"] != 50 || got["c.com"] != 20 {
		t.Errorf("longest = %v, want b.com and c.com (ties by name)", got)
	}
	if got := longest(sites, 10); len(got) != 4 {
		t.Errorf("longest under the cap = %v, want all 4", got)
	}
}
