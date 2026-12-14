package network

import (
	"encoding/json"
	"io"
	"strings"
)

// Event kinds network protection reports to fltr (see Supervisor.Events),
// which tells the parent.
const (
	// EventSteerConflict: another device (MAC) claims the router's address
	// while the router still answers: something else steers traffic the
	// way FLTR does, such as another filtering device.
	EventSteerConflict = "steer_conflict"
	// EventLargeNetwork: the home network (Subnet) is larger than FLTR
	// scans, or has more devices (Hosts) than it steers.
	EventLargeNetwork = "large_network"
	// EventBlocklist: the domain lists (re)loaded, with how many domains are
	// blocked by kind of site (Domains). Not for the parent: fltr reports it
	// in GET /metrics.
	EventBlocklist = "blocklist"
	// EventLookups: the names one device (Client) looked up in the last
	// minute (Lookups, how many times) and the addresses they gave (Addrs).
	// Not for the parent: fltr keeps them in its history, and names
	// connections it saw no name for by them.
	EventLookups = "lookups"
)

// NetEvent is something about the home network network protection tells
// fltr, for the parent.
type NetEvent struct {
	Kind   string `json:"kind"`
	MAC    string `json:"mac,omitempty"`    // EventSteerConflict: the other device
	Subnet string `json:"subnet,omitempty"` // EventLargeNetwork
	Hosts  int    `json:"hosts,omitempty"`  // EventLargeNetwork: addresses, or devices steered
	// Full: EventLargeNetwork because Hosts devices are steered already,
	// rather than because the subnet is too large to scan.
	Full bool `json:"full,omitempty"`
	// Domains: EventBlocklist, domains blocked by list category.
	Domains map[string]int `json:"domains,omitempty"`
	// EventLookups
	Client  string              `json:"client,omitempty"`
	Lookups map[string]int      `json:"lookups,omitempty"`
	Addrs   map[string][]string `json:"addrs,omitempty"`
}

// eventPrefix marks a NetEvent line in the log stream on the control socket.
const eventPrefix = "@event "

// writeNetEvent writes e to w as one control-socket line.
func writeNetEvent(w io.Writer, e NetEvent) {
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	w.Write(append(append([]byte(eventPrefix), b...), '\n'))
}

// parseNetEvent decodes a control-socket line, if it is a NetEvent.
func parseNetEvent(line string) (NetEvent, bool) {
	var e NetEvent
	rest, ok := strings.CutPrefix(line, eventPrefix)
	if !ok || json.Unmarshal([]byte(rest), &e) != nil || e.Kind == "" {
		return NetEvent{}, false
	}
	return e, true
}
