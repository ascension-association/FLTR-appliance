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

// oisdSwitch applies the app's OISD setting (settings.OISDSmall) to the domain
// lists: OISD Small in place of OISD Big, the default. Lists that don't
// include OISD Big (a -blocklists of someone's own) are left as they are.
type oisdSwitch struct {
	path string // the settings file; "" for none
	base []string

	mu     sync.Mutex
	small  bool
	mtime  time.Time
	loaded bool
}

// urls returns the domain lists to load now.
func (s *oisdSwitch) urls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return oisdURLs(s.base, s.small)
}

// oisdURLs is base with OISD Big swapped for OISD Small when small.
func oisdURLs(base []string, small bool) []string {
	out := slices.Clone(base)
	if small {
		if i := slices.Index(out, filter.OISDBig); i >= 0 {
			out[i] = filter.OISDSmall
		}
	}
	return out
}

// applies reports whether the setting changes anything for base.
func (s *oisdSwitch) applies() bool { return slices.Contains(s.base, filter.OISDBig) }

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
	changed := s.loaded && set.OISDSmall != s.small
	s.small, s.loaded = set.OISDSmall, true
	if changed || set.OISDSmall {
		if set.OISDSmall {
			log.Print("blocklist: OISD Small in place of OISD Big (the app's setting)")
		} else {
			log.Print("blocklist: back to OISD Big (the app's setting)")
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
