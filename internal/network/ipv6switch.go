package network

import (
	"log"
	"os"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/filter"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// ipv6Switch applies the app's "Block IPv6" setting (settings.IPv6Blocked), on unless a parent allowed IPv6,
// while network protection runs: the forward chain's IPv6 blocking, and
// the resolver's IPv6 answers.
type ipv6Switch struct {
	path    string
	blocker *filter.IPBlocker
	ss      *filter.SafeSearch // nil without the resolver
	allowed bool               // IPv6 allowed by the flags (-ipv6)

	mtime   time.Time
	on      bool
	applied bool
}

// apply reads the settings file if it changed and switches blocking to
// match.
func (s *ipv6Switch) apply() {
	var mtime time.Time
	if fi, err := os.Stat(s.path); err == nil {
		mtime = fi.ModTime()
	}
	if s.applied && mtime.Equal(s.mtime) {
		return
	}
	set, err := settings.Load(s.path)
	if err != nil {
		return // half-written or broken: keep what we have
	}
	s.mtime = mtime
	if s.applied && set.IPv6Blocked() == s.on {
		return
	}
	if err := s.blocker.SetIPv6Blocked(set.IPv6Blocked()); err != nil {
		log.Printf("ipv6: %v", err)
		return
	}
	if s.ss != nil {
		s.ss.SetBlockIPv6(!s.allowed || set.IPv6Blocked())
	}
	switch {
	case set.IPv6Blocked():
		log.Print("ipv6: blocked on the home network (the app's setting)")
	case s.applied:
		log.Print("ipv6: allowed again (the app's setting)")
	}
	s.on, s.applied = set.IPv6Blocked(), true
}

// watch applies the settings file every interval, forever.
func (s *ipv6Switch) watch(interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for range t.C {
		s.apply()
	}
}
