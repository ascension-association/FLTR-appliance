package filter

import (
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/atomicfile"
)

// DeviceLock limits one device to some domains (with their subdomains): a
// smart home device, once FLTR learned which sites it uses. Anything else
// it looks up is blocked, so copying its MAC address gets someone nowhere.
type DeviceLock struct {
	MAC     string       `json:"mac"`               // normalized
	Clients []netip.Addr `json:"clients,omitempty"` // its addresses fltr knows
	Domains []string     `json:"domains"`
}

// WriteDeviceLocks saves locks to path, replacing it atomically.
func WriteDeviceLocks(path string, locks []DeviceLock) error {
	if locks == nil {
		locks = []DeviceLock{}
	}
	b, err := json.MarshalIndent(locks, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(path, append(b, '\n'), 0o644)
}

// DeviceLocks holds the locks from a file that fltr writes, reloading it
// when it changes. A lookup's client is matched by its MAC address, from
// the neighbor table (so a lock holds over IPv4 and IPv6 alike), or by an
// address the file lists.
type DeviceLocks struct {
	path     string
	neighbor func(netip.Addr) net.HardwareAddr
	now      func() time.Time

	mu     sync.RWMutex
	mtime  time.Time
	byMAC  map[string]*DeviceLock
	byAddr map[netip.Addr]*DeviceLock

	cacheMu sync.Mutex
	macs    map[netip.Addr]cachedMAC
}

type cachedMAC struct {
	mac string
	at  time.Time
}

// macCacheFor is how long a client's MAC address is reused before the
// neighbor table is read again.
const macCacheFor = 30 * time.Second

// NewDeviceLocks reads path (a missing file locks nothing). neighbor finds a
// client's MAC address; nil matches by the listed addresses only.
func NewDeviceLocks(path string, neighbor func(netip.Addr) net.HardwareAddr) *DeviceLocks {
	l := &DeviceLocks{path: path, neighbor: neighbor, now: time.Now, macs: map[netip.Addr]cachedMAC{}}
	l.Reload()
	return l
}

// Reload rereads the file if it changed, and reports whether it did.
func (l *DeviceLocks) Reload() bool {
	fi, err := os.Stat(l.path)
	var mtime time.Time
	if err == nil {
		mtime = fi.ModTime()
	}
	l.mu.RLock()
	same := mtime.Equal(l.mtime) && l.byMAC != nil
	l.mu.RUnlock()
	if same {
		return false
	}
	var locks []DeviceLock
	if b, err := os.ReadFile(l.path); err == nil {
		if json.Unmarshal(b, &locks) != nil {
			return false // half-written or broken: keep what we have
		}
	}
	byMAC := map[string]*DeviceLock{}
	byAddr := map[netip.Addr]*DeviceLock{}
	for i := range locks {
		lk := &locks[i]
		for j, d := range lk.Domains {
			lk.Domains[j] = cleanDomain(d)
		}
		if hw, err := net.ParseMAC(lk.MAC); err == nil {
			byMAC[hw.String()] = lk
		}
		for _, a := range lk.Clients {
			byAddr[a.Unmap()] = lk
		}
	}
	l.mu.Lock()
	l.mtime, l.byMAC, l.byAddr = mtime, byMAC, byAddr
	l.mu.Unlock()
	return true
}

// Watch reloads the file every interval until stop is closed.
func (l *DeviceLocks) Watch(interval time.Duration, stop <-chan struct{}) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			l.Reload()
		}
	}
}

// Check reports whether client is a locked device, and if so whether name
// is one of the domains it may look up.
func (l *DeviceLocks) Check(client netip.Addr, name string) (locked, ok bool) {
	if l == nil {
		return false, false
	}
	client = client.Unmap()
	l.mu.RLock()
	empty := len(l.byMAC) == 0
	lk := l.byAddr[client]
	l.mu.RUnlock()
	if empty {
		return false, false
	}
	if mac := l.macOf(client); mac != "" {
		l.mu.RLock()
		if m := l.byMAC[mac]; m != nil {
			lk = m
		} else if lk != nil && lk.MAC != mac {
			// The address moved on to another device.
			lk = nil
		}
		l.mu.RUnlock()
	}
	if lk == nil {
		return false, false
	}
	n := cleanDomain(name)
	for _, d := range lk.Domains {
		if n == d || strings.HasSuffix(n, "."+d) {
			return true, true
		}
	}
	return true, false
}

// macOf is client's MAC address, from the neighbor table, cached briefly
// once known.
func (l *DeviceLocks) macOf(client netip.Addr) string {
	if l.neighbor == nil {
		return ""
	}
	now := l.now()
	l.cacheMu.Lock()
	c, ok := l.macs[client]
	l.cacheMu.Unlock()
	if ok && now.Sub(c.at) < macCacheFor {
		return c.mac
	}
	var mac string
	if hw := l.neighbor(client); hw != nil {
		mac = hw.String()
	}
	if mac == "" {
		// Not known yet (a new IPv6 address, say): ask again next time
		// rather than take it as no locked device's for a while.
		return ""
	}
	l.cacheMu.Lock()
	if len(l.macs) > 4096 {
		clear(l.macs)
	}
	l.macs[client] = cachedMAC{mac, now}
	l.cacheMu.Unlock()
	return mac
}
