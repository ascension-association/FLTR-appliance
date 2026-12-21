package main

import (
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/api"
	"github.com/ascension-association/FLTR-appliance/internal/conntrack"
	"github.com/ascension-association/FLTR-appliance/internal/history"
)

const camMAC = "aa:bb:cc:dd:ee:40"

func newUploadFixture(t *testing.T, dir string) (*uploadWatch, *protection, *[]string) {
	prot := newProtection("", time.Now)
	w := newUploadWatch(prot, filepath.Join(dir, "uploads.json"))
	smart := []string{camMAC}
	w.smart = func() []string { return smart }
	w.loc = func() *time.Location { return time.UTC }
	w.names = func() map[string]string { return map[string]string{"mac " + camMAC: "Front door camera"} }
	return w, prot, &smart
}

func camSent(site string, n int64) map[uploadKey]int64 {
	return map[uploadKey]int64{{"", "mac " + camMAC, site}: n}
}

// learnWeek has the camera send perHour each hour for a week and two hours,
// from start, a minute into each hour.
func learnWeek(w *uploadWatch, start time.Time, perHour int64) time.Time {
	at := start
	for range 7*24 + 2 {
		w.saw(camSent("camcloud.example", perHour), at.Add(time.Minute))
		at = at.Add(time.Hour)
	}
	return at
}

func uploadEvents(p *protection) []api.Event {
	_, evs := p.report()
	return slices.DeleteFunc(evs, func(e api.Event) bool { return e.Kind != eventLargeUpload })
}

func TestUploadLearnAndAlert(t *testing.T) {
	dir := t.TempDir()
	w, prot, _ := newUploadFixture(t, dir)
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	at := learnWeek(w, start, 2_000_000)
	if got := w.baselines()[camMAC]; got != 2_000_000 {
		t.Fatalf("baseline = %d, want 2000000", got)
	}

	// 40 MB is over ten times usual but under the 50 MB floor.
	w.saw(camSent("camcloud.example", 40_000_000), at.Add(time.Minute))
	if evs := uploadEvents(prot); len(evs) != 0 {
		t.Fatalf("events under the floor: %+v", evs)
	}
	// 30 MB more in the same hour, mostly elsewhere: unusual.
	w.saw(map[uploadKey]int64{
		{"", "mac " + camMAC, "files.example"}: 25_000_000,
		{"", "mac " + camMAC, "other.example"}: 5_000_000,
	}, at.Add(2*time.Minute))
	w.saw(camSent("camcloud.example", 10_000_000), at.Add(3*time.Minute))
	evs := uploadEvents(prot)
	if len(evs) != 1 {
		t.Fatalf("events = %+v, want one", evs)
	}
	e := evs[0]
	if e.Bytes != 80_000_000 || e.Minutes != 60 || e.UsualBytes != 2_000_000 || e.MAC != camMAC ||
		!slices.Equal(e.Servers, []string{"camcloud.example", "files.example", "other.example"}) {
		t.Errorf("event = %+v", e)
	}
	want := "Front door camera sent 80 MB to the internet in the hour from 2 AM, far more than usual (it usually sends about 2 MB an hour). Most of it went to camcloud.example, files.example and other.example. If nobody was using it, check it for updates, or unplug it."
	if e.Message != want {
		t.Errorf("message = %q\nwant      %q", e.Message, want)
	}

	// The next hour too: the same event grows.
	at = at.Add(time.Hour)
	w.saw(camSent("camcloud.example", 60_000_000), at.Add(time.Minute))
	evs = uploadEvents(prot)
	if len(evs) != 1 || evs[0].Bytes != 140_000_000 || evs[0].Minutes != 120 ||
		!strings.Contains(evs[0].Message, "140 MB to the internet in 2 hours today, from 2 AM") {
		t.Errorf("after a second hour: %+v", evs)
	}

	// That was expected: 80 MB an hour is usual now, kept across a restart.
	w.expect(camMAC)
	w2, prot2, _ := newUploadFixture(t, dir)
	if got := w2.baselines()[camMAC]; got != 80_000_000 {
		t.Errorf("baseline after expected = %d, want 80000000", got)
	}
	w2.saw(camSent("camcloud.example", 700_000_000), at.Add(time.Hour+time.Minute))
	if evs := uploadEvents(prot2); len(evs) != 0 {
		t.Errorf("alert under ten times the new usual: %+v", evs)
	}
}

func TestUploadStillLearning(t *testing.T) {
	w, prot, smart := newUploadFixture(t, t.TempDir())
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	// A week, but seen only a minute a day: not enough whole hours.
	for d := range 8 {
		w.saw(camSent("camcloud.example", 1_000), start.Add(time.Duration(d)*24*time.Hour))
	}
	w.saw(camSent("camcloud.example", 900_000_000), start.Add(8*24*time.Hour+time.Minute))
	if len(w.baselines()) != 0 || len(uploadEvents(prot)) != 0 {
		t.Errorf("learned from partial hours: %v, %+v", w.baselines(), uploadEvents(prot))
	}

	// Unmarked, it's forgotten; marked again, it learns anew.
	learnWeek(w, start.Add(9*24*time.Hour), 1_000)
	if len(w.baselines()) != 1 {
		t.Fatalf("not learned after a full week")
	}
	*smart = nil
	w.saw(nil, start.Add(20*24*time.Hour))
	*smart = []string{camMAC}
	w.saw(nil, start.Add(20*24*time.Hour+time.Minute))
	if len(w.baselines()) != 0 {
		t.Errorf("kept its baseline after being unmarked")
	}
}

func TestUploadAlertsOff(t *testing.T) {
	w, prot, _ := newUploadFixture(t, t.TempDir())
	w.on = func() bool { return false }
	at := learnWeek(w, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), 0)
	if got, ok := w.baselines()[camMAC]; !ok || got != 0 {
		t.Fatalf("baseline = %d, %v", got, ok)
	}
	w.saw(camSent("x.example", 900_000_000), at.Add(time.Minute))
	if evs := uploadEvents(prot); len(evs) != 0 {
		t.Errorf("alert with threat alerts off: %+v", evs)
	}
	w.on = func() bool { return true }
	w.saw(camSent("x.example", 1), at.Add(2*time.Minute))
	evs := uploadEvents(prot)
	if len(evs) != 1 || !strings.Contains(evs[0].Message, "it usually sends almost nothing") {
		t.Errorf("events = %+v", evs)
	}
}

func TestSizeWords(t *testing.T) {
	for n, want := range map[int64]string{
		0: "0 bytes", 999: "999 bytes", 1000: "1 KB", 1_500: "1.5 KB", 40_000_000: "40 MB",
		2_400_000_000: "2.4 GB", 12_300_000_000: "12 GB",
	} {
		if got := sizeWords(n); got != want {
			t.Errorf("sizeWords(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestBandwidthUploads(t *testing.T) {
	l, _ := history.Open(filepath.Join(t.TempDir(), "h"))
	home := netip.MustParsePrefix("192.168.1.0/24")
	b := newBandwidth(history.NewHourly(l), home.Contains, func(netip.Addr) (string, string) { return "", "mac " + camMAC })
	c := conntrack.Conn{ID: 1, Proto: 6, Client: netip.MustParseAddrPort("192.168.1.40:5000"), Server: netip.MustParseAddrPort("203.0.113.9:443")}
	var conns []conntrack.Conn
	b.dump = func() ([]conntrack.Conn, error) { return conns, nil }
	var got []map[uploadKey]int64
	b.upload = func(m map[uploadKey]int64, _ time.Time) { got = append(got, m) }

	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	c.BytesOut, c.BytesIn = 500, 500
	conns = []conntrack.Conn{c}
	b.tick(at) // takes stock
	c.BytesOut, c.BytesIn = 10_500, 90_500
	conns = []conntrack.Conn{c}
	b.tick(at.Add(time.Minute))
	k := uploadKey{"", "mac " + camMAC, "203.0.113.9"}
	if len(got) != 2 || len(got[0]) != 0 || got[1][k] != 10_000 {
		t.Errorf("uploads = %v, want nothing then 10000 sent", got)
	}
}
