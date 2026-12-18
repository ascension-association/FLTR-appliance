package network

import (
	"log"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/filter"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// oisdSwitch applies the app's OISD setting (settings.OISDBig) to the domain
// lists: OISD Big in place of OISD Small. Lists that don't include OISD
// Small (a -blocklists of someone's own) are left as they are.
type oisdSwitch struct {
	path string // the settings file; "" for none
	base []string

	mu     sync.Mutex
	big    bool
	mtime  time.Time
	loaded bool
}

// urls returns the domain lists to load now.
func (s *oisdSwitch) urls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return oisdURLs(s.base, s.big)
}

// oisdURLs is base with OISD Small swapped for OISD Big when big.
func oisdURLs(base []string, big bool) []string {
	out := slices.Clone(base)
	if big {
		if i := slices.Index(out, filter.OISDSmall); i >= 0 {
			out[i] = filter.OISDBig
		}
	}
	return out
}

// applies reports whether the setting changes anything for base.
func (s *oisdSwitch) applies() bool { return slices.Contains(s.base, filter.OISDSmall) }

// read rereads the settings file if it changed, and reports whether the
// lists to load changed.
func (s *oisdSwitch) read() bool {
	if s.path == "" || !s.applies() {
		return false
	}
	var mtime time.Time
	if fi, err := os.Stat(s.path); err == nil {
		mtime = fi.ModTime()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loaded && mtime.Equal(s.mtime) {
		return false
	}
	set, err := settings.Load(s.path)
	if err != nil {
		return false // half-written or broken: keep what we have
	}
	s.mtime = mtime
	changed := s.loaded && set.OISDBig != s.big
	s.big, s.loaded = set.OISDBig, true
	if changed || set.OISDBig {
		if set.OISDBig {
			log.Print("blocklist: OISD Big in place of OISD Small (the app's setting)")
		} else {
			log.Print("blocklist: back to OISD Small (the app's setting)")
		}
	}
	return changed
}

// watch rereads the settings file every interval, forever, and calls reload
// when the lists change.
func (s *oisdSwitch) watch(interval time.Duration, reload func()) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for range t.C {
		if s.read() {
			reload()
		}
	}
}
