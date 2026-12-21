package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/api"
	"github.com/ascension-association/FLTR-appliance/internal/atomicfile"
)

// A smart home device sends about the same to the internet hour after hour.
// One that suddenly sends far more than it learned to send has likely been
// taken over (or is backing something up). uploadWatch counts what each
// smart home device sends each hour, from the bandwidth sampler's conntrack
// byte counts, learns its usual hour in its first week, and after that
// tells the parent about an hour far above it. Phones and computers are
// left out: what they send varies too much to judge.

// eventLargeUpload: a smart home device sent far more than usual (one event
// per device per day, which grows with each further unusual hour).
const eventLargeUpload = "large_upload"

const (
	// uploadLearnFor is how long a device's hours are learned before they
	// are judged, as for the sites it looks up (see api's learnFor).
	uploadLearnFor = 7 * 24 * time.Hour
	// uploadLearnHours is how many whole hours a device needs to have been
	// watched before its usual hour counts: one that was off most of its
	// week keeps learning.
	uploadLearnHours = 48
	// uploadKeepHours bounds the hours kept while learning.
	uploadKeepHours = 14 * 24
	// An hour is unusual above both uploadTimes times the device's usual
	// (95th percentile) hour and uploadFloor: a device that usually sends
	// 100 KB an hour doesn't alert at 1 MB.
	uploadTimes = 10
	uploadFloor = 50_000_000
	// uploadMaxSites bounds the sites counted in an hour, per device.
	uploadMaxSites = 200
)

// uploadKey is what a device sent to a site: the bandwidth sampler's
// user, device ("mac ..." or "ip ...") and site.
type uploadKey struct{ user, device, site string }

// uploadDevice is one smart home device's learning, kept across restarts.
type uploadDevice struct {
	Since time.Time `json:"since"`           // learning started
	Hours []int64   `json:"hours,omitempty"` // whole hours' bytes, while learning
	// Learned: Usual is the 95th percentile hour and Most the largest, in
	// bytes.
	Learned bool  `json:"learned,omitempty"`
	Usual   int64 `json:"usual,omitempty"`
	Most    int64 `json:"most,omitempty"`
	// Spike is the largest unusual hour lately, which "That was expected"
	// takes as usual.
	Spike int64 `json:"spike,omitempty"`
}

// uploadHour is what a device sent in the hour from start.
type uploadHour struct {
	start time.Time
	bytes int64
	sites map[string]int64
	user  string
	// partial: watched from part way through (FLTR started, or the device
	// was marked), so it doesn't count toward learning.
	partial bool
}

type uploadWatch struct {
	prot *protection
	path string // the state file; "" keeps nothing
	// smart returns the MAC addresses of the smart home devices.
	smart func() []string
	names func() map[string]string // device names by "mac ..." / "ip ..."
	loc   func() *time.Location
	on    func() bool // threat alerts on (the app's switch)

	mu    sync.Mutex
	state map[string]*uploadDevice // by MAC
	hours map[string]*uploadHour   // this hour, by MAC
	// told is the unusual hour last in each device's event, and what it
	// had sent then, so each hour counts once as it grows.
	told map[string]uploadHour
}

func newUploadWatch(prot *protection, path string) *uploadWatch {
	w := &uploadWatch{
		prot: prot, path: path,
		loc: func() *time.Location { return time.Local }, on: func() bool { return true },
		state: map[string]*uploadDevice{}, hours: map[string]*uploadHour{},
		told: map[string]uploadHour{},
	}
	if path == "" {
		return w
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("reading %s: %v", path, err)
		}
		return w
	}
	var s map[string]*uploadDevice
	if err := json.Unmarshal(b, &s); err != nil {
		log.Printf("reading %s: %v (starting fresh)", path, err)
		return w
	}
	for mac, d := range s {
		if d != nil {
			w.state[mac] = d
		}
	}
	return w
}

// saveLocked writes the state file. w.mu is held.
func (w *uploadWatch) saveLocked() {
	if w.path == "" {
		return
	}
	b, err := json.Marshal(w.state)
	if err == nil {
		err = atomicfile.Write(w.path, b, 0o600)
	}
	if err != nil {
		log.Printf("saving %s: %v", w.path, err)
	}
}

// limit is the most a device that learned usual may send in an hour before
// it's unusual.
func uploadLimit(usual int64) int64 { return max(uploadTimes*usual, uploadFloor) }

// saw takes what devices sent since the bandwidth sampler's last tick, at
// now.
func (w *uploadWatch) saw(sent map[uploadKey]int64, now time.Time) {
	if w == nil || w.smart == nil {
		return
	}
	smart := map[string]bool{}
	for _, mac := range w.smart() {
		smart[mac] = true
	}
	loc := w.loc()
	t := now.In(loc)
	start := time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, loc)

	w.mu.Lock()
	defer w.mu.Unlock()
	changed := false
	// A device no longer marked is forgotten; marked again, it learns anew.
	for mac := range w.state {
		if !smart[mac] {
			delete(w.state, mac)
			delete(w.hours, mac)
			delete(w.told, mac)
			changed = true
		}
	}
	for mac := range smart {
		if w.state[mac] == nil {
			w.state[mac] = &uploadDevice{Since: now}
			changed = true
		}
		h := w.hours[mac]
		if h != nil && !h.start.Equal(start) {
			changed = w.finishLocked(mac, h, now) || changed
			h = nil
		}
		if h == nil {
			// The hour is whole only if the one before it was watched and
			// this one from its start.
			old := w.hours[mac]
			whole := old != nil && old.start.Add(time.Hour).Equal(start) && now.Sub(start) < 2*time.Minute
			h = &uploadHour{start: start, sites: map[string]int64{}, partial: !whole}
			w.hours[mac] = h
		}
	}
	for k, n := range sent {
		mac, ok := strings.CutPrefix(k.device, "mac ")
		h := w.hours[mac]
		if !ok || h == nil || n <= 0 {
			continue
		}
		h.bytes += n
		if k.user != "" {
			h.user = k.user
		}
		if _, ok := h.sites[k.site]; ok || len(h.sites) < uploadMaxSites {
			h.sites[k.site] += n
		}
	}
	for mac, h := range w.hours {
		d := w.state[mac]
		if d == nil || !d.Learned || h.bytes <= uploadLimit(d.Usual) || !w.on() {
			continue
		}
		if h.bytes > d.Spike {
			d.Spike = h.bytes
			changed = true
		}
		w.report(mac, d, h, now)
	}
	if changed {
		w.saveLocked()
	}
}

// finishLocked ends a device's hour h: while it's learning, the hour is
// learned. It reports whether the state changed. w.mu is held.
func (w *uploadWatch) finishLocked(mac string, h *uploadHour, now time.Time) bool {
	d := w.state[mac]
	if d == nil || d.Learned || h.partial {
		return false
	}
	d.Hours = append(d.Hours, h.bytes)
	if len(d.Hours) > uploadKeepHours {
		d.Hours = d.Hours[len(d.Hours)-uploadKeepHours:]
	}
	if now.Sub(d.Since) >= uploadLearnFor && len(d.Hours) >= uploadLearnHours {
		sorted := slices.Sorted(slices.Values(d.Hours))
		d.Usual = sorted[(len(sorted)*95+99)/100-1]
		d.Most = sorted[len(sorted)-1]
		d.Learned, d.Hours = true, nil
		log.Printf("%s, a smart home device, learned its usual upload: %s an hour (most %s)", mac, sizeWords(d.Usual), sizeWords(d.Most))
	}
	return true
}

// report records a device's unusual hour h: one event per device per day,
// with each unusual hour that day. w.mu is held.
func (w *uploadWatch) report(mac string, d *uploadDevice, h *uploadHour, now time.Time) {
	device := "mac " + mac
	name := ""
	if w.names != nil {
		name = w.names()[device]
	}
	loc := w.loc()
	day := now.In(loc).Format(time.DateOnly)
	told := w.told[mac]
	w.told[mac] = uploadHour{start: h.start, bytes: h.bytes}
	w.prot.update(eventLargeUpload, func(e api.Event) bool {
		return e.From != nil && e.From.In(loc).Format(time.DateOnly) == day && e.Device == device
	}, func(e *api.Event) {
		if e.From == nil {
			from := h.start
			e.User, e.From, e.Device, e.MAC = h.user, &from, device, mac
			e.Devices = []string{deviceTitle(name, mac)}
		}
		// Each hour counts once, growing with what it's sent so far.
		if e.Minutes > 0 && told.start.Equal(h.start) {
			e.Bytes += h.bytes - told.bytes
		} else {
			e.Minutes += 60
			e.Bytes += h.bytes
		}
		to := now
		e.To = &to
		e.UsualBytes = d.Usual
		e.Servers = topSites(h.sites, e.Servers, 3)
		e.Message = uploadMessage(*e, loc)
	})
}

// topSites returns the n sites sent the most to, with those already named
// first if they still are.
func topSites(sites map[string]int64, had []string, n int) []string {
	keys := slices.SortedFunc(maps.Keys(sites), func(a, b string) int {
		return cmp.Or(cmp.Compare(sites[b], sites[a]), strings.Compare(a, b))
	})
	out := slices.Clone(had)
	for _, s := range keys {
		if len(out) >= n {
			break
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// uploadMessage tells the parent about e: what was seen, then what to do.
func uploadMessage(e api.Event, loc *time.Location) string {
	who := strings.Join(e.Devices, ", ")
	var when string
	if hours := e.Minutes / 60; hours <= 1 {
		when = "in the hour from " + clockWords(e.From.In(loc))
	} else {
		when = fmt.Sprintf("in %d hours today, from %s", hours, clockWords(e.From.In(loc)))
	}
	usual := "it usually sends almost nothing"
	if e.UsualBytes >= 1000 {
		usual = "it usually sends about " + sizeWords(e.UsualBytes) + " an hour"
	}
	msg := fmt.Sprintf("%s sent %s to the internet %s, far more than usual (%s).", who, sizeWords(e.Bytes), when, usual)
	switch len(e.Servers) {
	case 0:
	case 1:
		msg += " Most of it went to " + e.Servers[0] + "."
	default:
		msg += " Most of it went to " + strings.Join(e.Servers[:len(e.Servers)-1], ", ") + " and " + e.Servers[len(e.Servers)-1] + "."
	}
	return msg + " If nobody was using it, check it for updates, or unplug it."
}

// clockWords says a time of day for the parent: "3 PM", "3:30 PM".
func clockWords(t time.Time) string {
	if t.Minute() == 0 {
		return t.Format("3 PM")
	}
	return t.Format("3:04 PM")
}

// sizeWords says how much n bytes is, for the parent: "2.4 GB", "40 MB".
func sizeWords(n int64) string {
	units := []string{"bytes", "KB", "MB", "GB", "TB"}
	f, u := float64(n), 0
	for f >= 1000 && u < len(units)-1 {
		f /= 1000
		u++
	}
	switch {
	case u == 0:
		return fmt.Sprintf("%d bytes", n)
	case f < 10:
		return strings.TrimSuffix(fmt.Sprintf("%.1f", f), ".0") + " " + units[u]
	default:
		return fmt.Sprintf("%.0f %s", f, units[u])
	}
}

// expect takes the device's latest unusual hour as usual ("That was
// expected"): an hour needs to be ten times that before it alerts again.
func (w *uploadWatch) expect(mac string) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	d := w.state[mac]
	if d == nil {
		return
	}
	if h := w.hours[mac]; h != nil {
		d.Spike = max(d.Spike, h.bytes)
	}
	d.Usual = max(d.Usual, d.Spike)
	d.Most = max(d.Most, d.Spike)
	d.Spike = 0
	w.saveLocked()
}

// baselines returns the usual hour of each smart home device that learned
// it, in bytes, by MAC.
func (w *uploadWatch) baselines() map[string]int64 {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	out := map[string]int64{}
	for mac, d := range w.state {
		if d.Learned {
			out[mac] = d.Usual
		}
	}
	return out
}
