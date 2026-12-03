package steer

import (
	"encoding/json"
	"log"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"
)

// knownFor is how long a client stays remembered without being seen.
const knownFor = 30 * 24 * time.Hour

// Known remembers the clients steered, in a file, so a restart steers them
// again at once. Without it, a client that was steered before (its ARP
// cache already has the gateway, so it doesn't broadcast for it) and that
// doesn't answer the startup scan in time (a sleeping phone) would go
// around FLTR until it reconnects: stopping hands every client back to the
// gateway.
type Known struct {
	path string
	now  func() time.Time

	mu      sync.Mutex
	clients map[netip.Addr]knownClient
	dirty   bool
}

type knownClient struct {
	IP   netip.Addr `json:"ip"`
	MAC  string     `json:"mac"`
	Seen time.Time  `json:"seen"`
}

// LoadKnown reads path ("" keeps nothing). A missing or broken file knows
// no clients.
func LoadKnown(path string) *Known {
	k := &Known{path: path, now: time.Now, clients: map[netip.Addr]knownClient{}}
	if path == "" {
		return k
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return k
	}
	var list []knownClient
	if err := json.Unmarshal(b, &list); err != nil {
		log.Printf("steer: %s: %v (starting over)", path, err)
		return k
	}
	for _, c := range list {
		k.clients[c.IP] = c
	}
	return k
}

// Targets returns the clients seen within knownFor.
func (k *Known) Targets() []Target {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []Target
	for _, c := range k.clients {
		mac, err := net.ParseMAC(c.MAC)
		if err != nil || k.now().Sub(c.Seen) > knownFor {
			continue
		}
		out = append(out, Target{IP: c.IP, MAC: mac})
	}
	slices.SortFunc(out, func(a, b Target) int { return a.IP.Compare(b.IP) })
	return out
}

// Saw records that the client ip is at mac now.
func (k *Known) Saw(ip netip.Addr, mac net.HardwareAddr) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	c, ok := k.clients[ip]
	// A MAC seen again within the hour needn't be written again.
	if ok && c.MAC == mac.String() && now.Sub(c.Seen) < time.Hour {
		return
	}
	k.clients[ip] = knownClient{IP: ip, MAC: mac.String(), Seen: now}
	k.dirty = true
}

// Save writes the clients if they changed, dropping those not seen within
// knownFor.
func (k *Known) Save() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.dirty || k.path == "" {
		return nil
	}
	var list []knownClient
	for ip, c := range k.clients {
		if k.now().Sub(c.Seen) > knownFor {
			delete(k.clients, ip)
			continue
		}
		list = append(list, c)
	}
	slices.SortFunc(list, func(a, b knownClient) int { return a.IP.Compare(b.IP) })
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	tmp := k.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, k.path); err != nil {
		return err
	}
	k.dirty = false
	return nil
}
