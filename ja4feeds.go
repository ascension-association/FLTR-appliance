package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/atomicfile"
	"github.com/ascension-association/FLTR-appliance/internal/ja4list"
)

// ja4Feeds keeps the JA4 lists FLTR downloads while running: the known
// malware fingerprints (r3m0s's database and FoxIO's mapping, refreshed
// daily) and ja4db's names for ordinary software (downloaded once, as the
// snapshot never changes). None of it is built into the image.
type ja4Feeds struct {
	dir    string // where the downloads are kept; "" keeps nothing
	client *http.Client
	// The sources, overridable in tests.
	dataset, reference, foxio, ja4db, ja4dbSum string

	list atomic.Pointer[ja4list.List]
	db   atomic.Pointer[ja4list.DB]

	mu               sync.Mutex
	fetched, tried   time.Time // the malware sources: last success, last try
	dbTried          time.Time
	lastErr, lastDBE string
}

const (
	ja4Refresh = 24 * time.Hour   // the malware sources
	ja4Retry   = 10 * time.Minute // after a failed download
	ja4dbRetry = time.Hour
)

func newJA4Feeds(dir string) *ja4Feeds {
	f := &ja4Feeds{
		dir: dir, client: &http.Client{Timeout: 2 * time.Minute},
		dataset: r3m0sDatasetURL, reference: r3m0sReferenceURL, foxio: foxioMappingURL,
		ja4db: ja4dbURL, ja4dbSum: ja4dbSHA256,
	}
	f.load()
	return f
}

func (f *ja4Feeds) path(name string) string { return filepath.Join(f.dir, name) }

// The files kept in dir.
const (
	ja4DatasetFile   = "ja4-r3m0s-dataset.csv"
	ja4ReferenceFile = "ja4-r3m0s-referenceset.csv"
	ja4FoxIOFile     = "ja4-foxio-mapping.csv"
	ja4dbFile        = "ja4db.json"
)

// load reads what earlier runs downloaded.
func (f *ja4Feeds) load() {
	if f.dir == "" {
		return
	}
	if b, err := os.ReadFile(f.path(ja4dbFile)); err == nil {
		var db ja4list.DB
		if err := json.Unmarshal(b, &db); err != nil {
			log.Printf("reading %s: %v", f.path(ja4dbFile), err)
		} else {
			f.db.Store(&db)
		}
	}
	var got [3][]byte
	for i, name := range []string{ja4DatasetFile, ja4ReferenceFile, ja4FoxIOFile} {
		b, err := os.ReadFile(f.path(name))
		if err != nil {
			return
		}
		got[i] = b
	}
	if fi, err := os.Stat(f.path(ja4DatasetFile)); err == nil {
		f.fetched = fi.ModTime()
	}
	if err := f.build(got); err != nil {
		log.Printf("JA4 lists: %v", err)
	}
}

// build makes the malware list from the three files.
func (f *ja4Feeds) build(got [3][]byte) error {
	l, err := ja4list.Build(ja4list.Sources{
		Dataset: bytes.NewReader(got[0]), Reference: bytes.NewReader(got[1]), FoxIO: bytes.NewReader(got[2]),
		DB: f.db.Load(),
	})
	if err != nil {
		return err
	}
	f.list.Store(l)
	log.Printf("JA4 lists: %d known malware and testing tool fingerprints, %d names from ja4db", l.Len(), len(f.dbLabels()))
	return nil
}

func (f *ja4Feeds) dbLabels() map[string]string {
	if db := f.db.Load(); db != nil {
		return db.Labels
	}
	return nil
}

// tick downloads what's due.
func (f *ja4Feeds) tick(now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if now.Sub(f.fetched) >= ja4Refresh && now.Sub(f.tried) >= ja4Retry {
		f.tried = now
		err := f.refresh()
		if err == nil {
			f.fetched = now
		}
		f.report(err, &f.lastErr, "downloading the JA4 malware lists")
	}
	if f.db.Load() == nil && now.Sub(f.dbTried) >= ja4dbRetry {
		f.dbTried = now
		f.report(f.fetchDB(), &f.lastDBE, "downloading ja4db's software names")
	}
}

// report logs err if it isn't the one logged last.
func (f *ja4Feeds) report(err error, last *string, what string) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if msg != "" && msg != *last {
		log.Printf("%s: %v (trying again later)", what, err)
	}
	*last = msg
}

// refresh downloads the malware sources and rebuilds the list.
func (f *ja4Feeds) refresh() error {
	var got [3][]byte
	for i, u := range []string{f.dataset, f.reference, f.foxio} {
		b, err := fetchJA4(f.client, u)
		if err != nil {
			return err
		}
		got[i] = b
	}
	if err := f.build(got); err != nil {
		return err
	}
	if f.dir != "" {
		for i, name := range []string{ja4DatasetFile, ja4ReferenceFile, ja4FoxIOFile} {
			if err := atomicfile.Write(f.path(name), got[i], 0o600); err != nil {
				log.Printf("saving %s: %v", f.path(name), err)
			}
		}
	}
	return nil
}

// fetchDB downloads ja4db's snapshot, checks it, and keeps what FLTR uses
// of it: names for ordinary software, and which fingerprints are ordinary.
func (f *ja4Feeds) fetchDB() error {
	b, err := fetchJA4(f.client, f.ja4db)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != f.ja4dbSum {
		return fmt.Errorf("%s: SHA-256 %s, want %s", f.ja4db, got, f.ja4dbSum)
	}
	var keys []string
	if f.dir != "" {
		d, _ := os.ReadFile(f.path(ja4DatasetFile))
		r, _ := os.ReadFile(f.path(ja4ReferenceFile))
		keys, _ = ja4list.MalwareNames(bytes.NewReader(d), bytes.NewReader(r))
	}
	db, err := ja4list.ParseDB(bytes.NewReader(b), keys)
	if err != nil {
		return err
	}
	f.db.Store(db)
	if f.dir != "" {
		if j, err := json.Marshal(db); err == nil {
			if err := atomicfile.Write(f.path(ja4dbFile), j, 0o600); err != nil {
				log.Printf("saving %s: %v", f.path(ja4dbFile), err)
			}
		}
	}
	// Its ordinary fingerprints keep more off the malware list.
	if f.dir != "" {
		var got [3][]byte
		for i, name := range []string{ja4DatasetFile, ja4ReferenceFile, ja4FoxIOFile} {
			if got[i], err = os.ReadFile(f.path(name)); err != nil {
				return nil
			}
		}
		return f.build(got)
	}
	return nil
}

// run downloads what's due now and then.
func (f *ja4Feeds) run() {
	time.Sleep(30 * time.Second) // let the network come up
	f.tick(time.Now())
	for now := range time.Tick(ja4Retry) {
		f.tick(now)
	}
}

// malware looks ja4 up on the malware list.
func (f *ja4Feeds) malware(ja4 string) (ja4list.Entry, bool) {
	if f == nil {
		return ja4list.Entry{}, false
	}
	return f.list.Load().Lookup(ja4)
}

// label names the software with ja4 from ja4db, never with a malware name.
func (f *ja4Feeds) label(ja4 string) string {
	if f == nil {
		return ""
	}
	if _, bad := f.malware(ja4); bad {
		return ""
	}
	return f.db.Load().Label(ja4)
}
