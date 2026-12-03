package filter

import (
	"encoding/json"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"
)

// DeviceProfiles says which devices network protection treats differently
// for sign-in (see fltr's app API): fltr writes it, the resolver reads it.
type DeviceProfiles struct {
	// Held devices are waiting to sign in on FLTR's page: every name they
	// look up answers with FLTR's address, so their browsers and their
	// connection checks land on the page.
	Held []netip.Addr `json:"held"`
	// Guests are let in by a parent with only the locked categories
	// blocked (see Blocklist.Locked).
	Guests []netip.Addr `json:"guests"`
}

// WriteDeviceProfiles saves p to path, replacing it atomically.
func WriteDeviceProfiles(path string, p DeviceProfiles) error {
	if p.Held == nil {
		p.Held = []netip.Addr{}
	}
	if p.Guests == nil {
		p.Guests = []netip.Addr{}
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Profiles holds the profiles from a file that fltr writes, reloading it
// when it changes. A missing file holds no device and has no guests.
type Profiles struct {
	path string

	mu     sync.RWMutex
	mtime  time.Time
	held   []netip.Addr
	guests []netip.Addr
}

// NewProfiles reads path.
func NewProfiles(path string) *Profiles {
	p := &Profiles{path: path}
	p.Reload()
	return p
}

// Reload rereads the file if it changed, and reports whether it did.
func (p *Profiles) Reload() bool {
	fi, err := os.Stat(p.path)
	var mtime time.Time
	if err == nil {
		mtime = fi.ModTime()
	}
	p.mu.RLock()
	same := mtime.Equal(p.mtime)
	p.mu.RUnlock()
	if same {
		return false
	}
	var dp DeviceProfiles
	if b, err := os.ReadFile(p.path); err == nil {
		if json.Unmarshal(b, &dp) != nil {
			return false // half-written or broken: keep what we have
		}
	}
	p.mu.Lock()
	p.mtime, p.held, p.guests = mtime, dp.Held, dp.Guests
	p.mu.Unlock()
	return true
}

// Watch reloads the file every interval until stop is closed.
func (p *Profiles) Watch(interval time.Duration, stop <-chan struct{}) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			p.Reload()
		}
	}
}

// Held reports whether client is waiting to sign in.
func (p *Profiles) Held(client netip.Addr) bool { return p.has(&p.held, client) }

// Guest reports whether client is a guest.
func (p *Profiles) Guest(client netip.Addr) bool { return p.has(&p.guests, client) }

func (p *Profiles) has(list *[]netip.Addr, client netip.Addr) bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return slices.Contains(*list, client.Unmap())
}
