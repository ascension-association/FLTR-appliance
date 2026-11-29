package filter

import (
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

// DeviceAllow lets some devices, or all of them, look up a domain (and its
// subdomains) that a domain list blocks: a parent allowed it from the app.
type DeviceAllow struct {
	Domain  string       `json:"domain"`
	Clients []netip.Addr `json:"clients"`         // the devices' current IP addresses
	All     bool         `json:"all,omitempty"`   // every device (Clients is ignored)
	Until   *time.Time   `json:"until,omitempty"` // nil: until the parent takes it back
}

// WriteDeviceAllows saves allows to path, replacing it atomically.
func WriteDeviceAllows(path string, allows []DeviceAllow) error {
	if allows == nil {
		allows = []DeviceAllow{}
	}
	b, err := json.MarshalIndent(allows, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// DeviceAllows holds the allows from a file that another process (fltr)
// writes, reloading it when it changes.
type DeviceAllows struct {
	path string
	now  func() time.Time

	mu     sync.RWMutex
	mtime  time.Time
	allows []DeviceAllow
}

// NewDeviceAllows reads path (a missing file allows nothing).
func NewDeviceAllows(path string) *DeviceAllows {
	a := &DeviceAllows{path: path, now: time.Now}
	a.Reload()
	return a
}

// Reload rereads the file if it changed, and reports whether it did.
func (a *DeviceAllows) Reload() bool {
	fi, err := os.Stat(a.path)
	var mtime time.Time
	if err == nil {
		mtime = fi.ModTime()
	}
	a.mu.RLock()
	same := mtime.Equal(a.mtime)
	a.mu.RUnlock()
	if same {
		return false
	}
	var allows []DeviceAllow
	if b, err := os.ReadFile(a.path); err == nil {
		if json.Unmarshal(b, &allows) != nil {
			return false // half-written or broken: keep what we have
		}
	}
	for i := range allows {
		allows[i].Domain = cleanDomain(allows[i].Domain)
	}
	a.mu.Lock()
	a.mtime, a.allows = mtime, allows
	a.mu.Unlock()
	return true
}

// Watch reloads the file every interval until stop is closed.
func (a *DeviceAllows) Watch(interval time.Duration, stop <-chan struct{}) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			a.Reload()
		}
	}
}

// Allowed reports whether client may look up name.
func (a *DeviceAllows) Allowed(client netip.Addr, name string) bool {
	if a == nil {
		return false
	}
	n := cleanDomain(name)
	now := a.now()
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, al := range a.allows {
		if al.Until != nil && !now.Before(*al.Until) {
			continue
		}
		if n != al.Domain && !strings.HasSuffix(n, "."+al.Domain) {
			continue
		}
		if al.All {
			return true
		}
		for _, c := range al.Clients {
			if c.Unmap() == client.Unmap() {
				return true
			}
		}
	}
	return false
}
