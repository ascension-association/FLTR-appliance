package network

import (
	"log"
	"os"
	"strings"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/settings"
	"github.com/ascension-association/FLTR-appliance/internal/steer"
)

// excludeWatch keeps the devices never steered: those of -exclude, and the
// app's (settings.SteerExclude), reread when the settings file changes.
type excludeWatch struct {
	path  string // fltr's settings file, or ""
	flags *steer.Exclusions

	loaded bool      // load has returned a list
	mtime  time.Time // of the settings file last read
	cur    string    // the app's list as last applied
}

// load returns the devices excluded now, and whether that changed since the
// last call. The first call always returns a list: -exclude's alone if the
// settings can't be read.
func (w *excludeWatch) load() (*steer.Exclusions, bool) {
	first := !w.loaded
	w.loaded = true
	if w.path == "" {
		return w.flags, first
	}
	var mtime time.Time
	if fi, err := os.Stat(w.path); err == nil {
		mtime = fi.ModTime()
	}
	if !first && mtime.Equal(w.mtime) {
		return nil, false
	}
	var app *steer.Exclusions
	set, err := settings.Load(w.path)
	if err == nil {
		list := strings.Join(set.SteerExclude, ",")
		if app, err = steer.ParseExclusions(list); err == nil {
			w.mtime = mtime
			if !first && list == w.cur {
				return nil, false
			}
			switch {
			case list != "":
				log.Printf("steer: not steering these devices (the app's setting): %s", list)
			case !first:
				log.Print("steer: the app excludes no devices now")
			}
			w.cur = list
			return w.flags.Merge(app), true
		}
		log.Printf("steer: the app's excluded devices: %v", err)
	}
	// Half-written or broken: keep what we have, and try again.
	if first {
		return w.flags, true
	}
	return nil, false
}

// watch applies changes to s every interval, forever.
func (w *excludeWatch) watch(s *steer.Steerer, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for range t.C {
		if e, ok := w.load(); ok {
			s.SetExclude(e)
		}
	}
}
