package network

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/filter"
)

func TestBlockReporter(t *testing.T) {
	var got []BlockEvent
	r := newBlockReporter(func(e BlockEvent) { got = append(got, e) })
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return now }
	kid := netip.MustParseAddr("192.168.1.10")
	gambling := "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling-onlydomains.txt"

	r.report(filter.Block{Client: kid, Name: "www.bet.example", List: gambling, Entry: "bet.example"})
	r.report(filter.Block{Client: kid, Name: "bet.example", List: gambling, Entry: "bet.example"}) // same entry: repeat
	r.report(filter.Block{Client: netip.MustParseAddr("192.168.1.11"), Name: "bet.example", List: gambling, Entry: "bet.example"})
	r.report(filter.Block{Client: kid, Name: "ads.example", List: "https://small.oisd.nl/", Entry: "ads.example"}) // quiet
	r.report(filter.Block{Client: netip.MustParseAddr("127.0.0.1"), Name: "bet.example", List: gambling})          // the appliance itself
	now = now.Add(blockRepeat)
	r.report(filter.Block{Client: kid, Name: "bet.example", List: gambling, Entry: "bet.example"})

	if len(got) != 3 {
		t.Fatalf("reported %d, want 3: %+v", len(got), got)
	}
	if e := got[0]; e.Host != "www.bet.example" || e.List != "HaGeZi Gambling" || e.Category != "Gambling" || e.Source != gambling || e.Client != "192.168.1.10" {
		t.Errorf("first event = %+v", e)
	}
	if got[1].Client != "192.168.1.11" || !got[2].Time.Equal(now) {
		t.Errorf("events = %+v", got)
	}
}

func TestBlockEventLine(t *testing.T) {
	var b bytes.Buffer
	want := BlockEvent{Time: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC), Client: "192.168.1.10", Host: "bet.example", List: "L", Category: "C"}
	writeBlockEvent(&b, want)
	line := bytes.TrimSuffix(b.Bytes(), []byte("\\n"))
	got, ok := parseBlockEvent(string(bytes.TrimSuffix(b.Bytes(), []byte("\n"))))
	if !ok || got != want {
		t.Errorf("round trip of %q = %+v, %v", line, got, ok)
	}
	for _, l := range []string{"hello", "@block ", "@block {not json", "dns: @block {}"} {
		if _, ok := parseBlockEvent(l); ok {
			t.Errorf("parseBlockEvent(%q) took it", l)
		}
	}
}
