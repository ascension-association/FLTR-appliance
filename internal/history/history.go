// Package history keeps FLTR's long-term record, for audits and charts:
// every change a parent made to what FLTR blocks, and hourly metrics of
// what it blocked and how much managed time was used. Unlike the block log
// it never rotates or ages out. It is one JSON object per line, in a file
// per month (UTC): <dir>/2026-11.jsonl.
package history

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
)

// Entry types.
const (
	TypeChange = "change" // a parent changed what FLTR blocks
	TypeHour   = "hour"   // metrics for one hour, one person or device
)

// Entry is one line of the history.
type Entry struct {
	Type string    `json:"type"`
	Time time.Time `json:"time"` // when the change was made, or the hour's start (UTC)

	// For TypeChange: as in the block log (blocklog.Entry with reason
	// "change"): the phone's address, what kind of change, the site if any,
	// and how in words.
	Client string `json:"client,omitempty"`
	Change string `json:"change,omitempty"`
	Host   string `json:"host,omitempty"`
	Detail string `json:"detail,omitempty"`

	// For TypeHour: whose metrics, by user when the device belongs to one
	// and by device ("mac aa:bb:..." or "ip 192.168.1.23") for blocks.
	User   string `json:"user,omitempty"`
	Device string `json:"device,omitempty"`
	// Blocks counts blocks by reason (blocklog Entry.Reason, e.g.
	// "allowance_exhausted", "blocklist"); Categories the domain-list
	// blocks by kind of site ("Gambling"); Apps the other blocks by app
	// ("YouTube"). Allowed counts lookups a list blocks that a parent's
	// allow let through.
	Blocks     map[string]int `json:"blocks,omitempty"`
	Categories map[string]int `json:"categories,omitempty"`
	Apps       map[string]int `json:"apps,omitempty"`
	Allowed    int            `json:"allowed,omitempty"`
	// Managed time the user used in the hour, and by its end, that day.
	UsedSeconds      int64 `json:"used_seconds,omitempty"`
	UsedTodaySeconds int64 `json:"used_today_seconds,omitempty"`
	// Time with any activity, not only what's managed: in the hour, and by
	// its end, that day.
	AllSeconds      int64 `json:"all_seconds,omitempty"`
	AllTodaySeconds int64 `json:"all_today_seconds,omitempty"`
	// AppSeconds is the time in the hour each app was in use (see Active),
	// by nDPI protocol name, e.g. {"YouTube": 1200, "Roblox": 2400}: on the
	// user's entry (no device) for someone's devices, else on the device's.
	AppSeconds map[string]int64 `json:"app_seconds,omitempty"`
	// SiteSeconds is the time in the hour on each website no app accounts
	// for (the "TLS", "QUIC" and "HTTP" of AppSeconds), by registrable
	// domain, e.g. {"wikipedia.org": 600}: the maxSites longest, on the same
	// entry as AppSeconds (see ActiveSite).
	SiteSeconds map[string]int64 `json:"site_seconds,omitempty"`
	// Bandwidth: bytes the device moved in the hour (both directions, all
	// traffic), and the sites that moved the most, most first. Sites are
	// named by their registrable domain ("googlevideo.com"), or the server's
	// address when FLTR didn't see a name; the rest are summed as "other".
	Bytes      int64         `json:"bytes,omitempty"`
	TopDomains []DomainBytes `json:"top_domains,omitempty"`
	// TopLookups are the sites the device looked up most in the hour (by
	// registrable domain, from network protection's resolver), most first,
	// the rest summed as "other".
	TopLookups []DomainCount `json:"top_lookups,omitempty"`

	domains map[string]int64 // while the hour runs
	lookups map[string]int64 // while the hour runs
}

// DomainCount is how many times a site was looked up in an hour.
type DomainCount struct {
	Domain string `json:"domain"`
	Count  int64  `json:"count"`
}

// DomainBytes is a site's share of an hour's bandwidth.
type DomainBytes struct {
	Domain string `json:"domain"`
	Bytes  int64  `json:"bytes"`
}

// topDomains is how many sites an hour keeps by name.
const topDomains = 10

// Log appends entries to the monthly files in a directory. It is safe for
// concurrent use.
type Log struct {
	dir string
	mu  sync.Mutex
}

// Open returns the log in dir, creating dir if needed.
func Open(dir string) (*Log, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Log{dir: dir}, nil
}

func (l *Log) file(t time.Time) string {
	return filepath.Join(l.dir, t.UTC().Format("2006-01")+".jsonl")
}

// Append writes e to the file of its month.
func (l *Log) Append(e Entry) error {
	e.Time = e.Time.UTC()
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.file(e.Time), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// Read returns the entries from since (inclusive) to until (exclusive; zero
// means now), of type typ ("" for all), oldest first, at most limit of the
// oldest.
func (l *Log) Read(since, until time.Time, typ string, limit int) ([]Entry, error) {
	if until.IsZero() {
		until = time.Now()
	}
	names, err := filepath.Glob(filepath.Join(l.dir, "*.jsonl"))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	out := []Entry{}
	first, last := since.UTC().Format("2006-01"), until.UTC().Format("2006-01")
	for _, name := range names {
		month := strings.TrimSuffix(filepath.Base(name), ".jsonl")
		if month < first || month > last {
			continue
		}
		f, err := os.Open(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			var e Entry
			if json.Unmarshal(sc.Bytes(), &e) != nil {
				continue // a torn last line after a power cut
			}
			if e.Time.Before(since) || !e.Time.Before(until) || (typ != "" && e.Type != typ) {
				continue
			}
			out = append(out, e)
			if len(out) >= limit {
				f.Close()
				return out, nil
			}
		}
		err = sc.Err()
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	return out, nil
}

// Hourly sums blocks and use into one Entry per hour and person or device,
// and appends the finished hours to a Log. It is safe for concurrent use. A
// nil Hourly drops what bandwidth measures.
type Hourly struct {
	log *Log

	mu      sync.Mutex
	buckets map[bucketKey]*Entry
	used    map[string]time.Duration // user -> use so far today, last seen
	all     map[string]time.Duration // the same for time with any activity
}

type bucketKey struct {
	hour         time.Time
	user, device string
}

// NewHourly returns an Hourly appending to log.
func NewHourly(log *Log) *Hourly {
	return &Hourly{log: log, buckets: map[bucketKey]*Entry{}, used: map[string]time.Duration{}, all: map[string]time.Duration{}}
}

func (h *Hourly) bucket(t time.Time, user, device string) *Entry {
	k := bucketKey{t.UTC().Truncate(time.Hour), user, device}
	b := h.buckets[k]
	if b == nil {
		b = &Entry{Type: TypeHour, Time: k.hour, User: user, Device: device}
		h.buckets[k] = b
	}
	return b
}

// Block counts a block log entry (changes are recorded with Change).
func (h *Hourly) Block(e blocklog.Entry) {
	if e.Reason == blocklog.ReasonChange {
		return
	}
	device := ""
	switch {
	case e.MAC != "":
		device = "mac " + e.MAC
	case e.Client != "":
		device = "ip " + e.Client
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	b := h.bucket(e.Time, e.User, device)
	if e.Reason == blocklog.ReasonAllowed {
		b.Allowed++
		return
	}
	if b.Blocks == nil {
		b.Blocks = map[string]int{}
	}
	b.Blocks[e.Reason]++
	if e.Reason == blocklog.ReasonBlocklist {
		if e.Category != "" {
			if b.Categories == nil {
				b.Categories = map[string]int{}
			}
			b.Categories[e.Category]++
		}
		return
	}
	app := e.Class
	if i := strings.LastIndexByte(app, '.'); i >= 0 {
		app = app[i+1:]
	}
	if app != "" {
		if b.Apps == nil {
			b.Apps = map[string]int{}
		}
		b.Apps[app]++
	}
}

// Used records that user has used today managed time so far, at t.
func (h *Hourly) Used(user string, today time.Duration, t time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delta := sinceLast(h.used, user, today)
	b := h.bucket(t, user, "")
	b.UsedSeconds += int64(delta / time.Second)
	b.UsedTodaySeconds = int64(today / time.Second)
}

// All records that user has been active for today so far, at t, with
// anything at all.
func (h *Hourly) All(user string, today time.Duration, t time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delta := sinceLast(h.all, user, today)
	b := h.bucket(t, user, "")
	b.AllSeconds += int64(delta / time.Second)
	b.AllTodaySeconds = int64(today / time.Second)
}

// sinceLast returns how much today adds to what seen has for user, and
// keeps today there.
func sinceLast(seen map[string]time.Duration, user string, today time.Duration) time.Duration {
	delta := today - seen[user]
	if delta < 0 { // a new day (missed its reset)
		delta = today
	}
	seen[user] = today
	return delta
}

// Bytes records n bytes moved by a device (and its user, if any) with
// domain, at t.
func (h *Hourly) Bytes(user, device, domain string, n int64, t time.Time) {
	if h == nil || n <= 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	b := h.bucket(t, user, device)
	b.Bytes += n
	if b.domains == nil {
		b.domains = map[string]int64{}
	}
	b.domains[domain] += n
}

// Lookups records that device (user's, if anyone's) looked up site n
// times up to t.
func (h *Hourly) Lookups(user, device, site string, n int64, t time.Time) {
	if h == nil || n <= 0 || site == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	b := h.bucket(t, user, device)
	if b.lookups == nil {
		b.lookups = map[string]int64{}
	}
	b.lookups[site] += n
}

// Active records that user's devices (or, for nobody's, device) used app for
// d up to t.
func (h *Hourly) Active(user, device, app string, d time.Duration, t time.Time) {
	if h == nil || d <= 0 || app == "" {
		return
	}
	if user != "" {
		device = ""
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	b := h.bucket(t, user, device)
	if b.AppSeconds == nil {
		b.AppSeconds = map[string]int64{}
	}
	b.AppSeconds[app] += int64(d / time.Second)
}

// ActiveSite records that a website no app accounts for was in use for d,
// as Active does for apps.
func (h *Hourly) ActiveSite(user, device, site string, d time.Duration, t time.Time) {
	if h == nil || d <= 0 || site == "" {
		return
	}
	if user != "" {
		device = ""
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	b := h.bucket(t, user, device)
	if b.SiteSeconds == nil {
		b.SiteSeconds = map[string]int64{}
	}
	b.SiteSeconds[site] += int64(d / time.Second)
}

// maxSites is how many sites an hour keeps in SiteSeconds, the longest.
const maxSites = 20

// longest keeps the n sites used longest (ties by name, for a stable
// result).
func longest(sites map[string]int64, n int) map[string]int64 {
	if len(sites) <= n {
		return sites
	}
	names := make([]string, 0, len(sites))
	for s := range sites {
		names = append(names, s)
	}
	sort.Slice(names, func(i, j int) bool {
		if sites[names[i]] != sites[names[j]] {
			return sites[names[i]] > sites[names[j]]
		}
		return names[i] < names[j]
	})
	kept := make(map[string]int64, n)
	for _, s := range names[:n] {
		kept[s] = sites[s]
	}
	return kept
}

// NewDay forgets the use so far: the daily reset cleared it.
func (h *Hourly) NewDay() {
	h.mu.Lock()
	h.used = map[string]time.Duration{}
	h.all = map[string]time.Duration{}
	h.mu.Unlock()
}

// Flush appends the hours that ended by now, oldest first. Hours that fail
// to write are kept for the next Flush.
func (h *Hourly) Flush(now time.Time) error {
	h.mu.Lock()
	var done []*Entry
	cur := now.UTC().Truncate(time.Hour)
	for k, b := range h.buckets {
		if k.hour.Before(cur) {
			b.TopDomains = top(b.domains)
			b.TopLookups = topCounts(b.lookups)
			b.SiteSeconds = longest(b.SiteSeconds, maxSites)
			b.domains = nil
			done = append(done, b)
			delete(h.buckets, k)
		}
	}
	h.mu.Unlock()
	sort.Slice(done, func(i, j int) bool {
		a, b := done[i], done[j]
		if !a.Time.Equal(b.Time) {
			return a.Time.Before(b.Time)
		}
		return a.User+" "+a.Device < b.User+" "+b.Device
	})
	var first error
	for i, e := range done {
		if err := h.log.Append(*e); err != nil {
			h.mu.Lock()
			for _, e := range done[i:] {
				h.buckets[bucketKey{e.Time, e.User, e.Device}] = e
			}
			h.mu.Unlock()
			return err
		}
	}
	return first
}

// top lists the topDomains sites that moved the most, most first, and the
// rest as "other".
// topCounts is top for lookups.
func topCounts(lookups map[string]int64) []DomainCount {
	ds := top(lookups)
	if ds == nil {
		return nil
	}
	cs := make([]DomainCount, len(ds))
	for i, d := range ds {
		cs[i] = DomainCount{d.Domain, d.Bytes}
	}
	return cs
}

func top(domains map[string]int64) []DomainBytes {
	if len(domains) == 0 {
		return nil
	}
	all := make([]DomainBytes, 0, len(domains))
	for d, n := range domains {
		all = append(all, DomainBytes{d, n})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Bytes != all[j].Bytes {
			return all[i].Bytes > all[j].Bytes
		}
		return all[i].Domain < all[j].Domain
	})
	if len(all) <= topDomains {
		return all
	}
	other := DomainBytes{Domain: "other"}
	for _, d := range all[topDomains:] {
		other.Bytes += d.Bytes
	}
	return append(all[:topDomains:topDomains], other)
}
