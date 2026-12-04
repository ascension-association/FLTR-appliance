package main

import (
	"strconv"
	"strings"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/api"
	"github.com/ascension-association/FLTR-appliance/internal/v6watch"
)

const (
	// ipv6Settle is how long the router must have offered IPv6 before the
	// parent hears of it, so the devices that took it up are counted.
	ipv6Settle = 2 * time.Minute
	// ipv6Quiet is how long FLTR must have been listening before it says
	// IPv6 stopped: routers advertise every 10 minutes or so, and an offer
	// heard before a restart isn't heard again until the next one.
	ipv6Quiet = 30 * time.Minute
)

// checkIPv6 tells prot whether the router offers IPv6, from a v6watch
// report, once that's settled. listening is how long the watch has run.
func checkIPv6(prot *protection, r v6watch.Report, on bool, now time.Time, listening time.Duration) {
	switch {
	case on && now.Sub(r.Since) >= ipv6Settle:
		prot.ipv6(true, len(r.Devices))
	case !on && listening >= ipv6Quiet:
		prot.ipv6(false, 0)
	}
}

// ipv6Report is a v6watch report for GET /status.
func ipv6Report(r v6watch.Report) *api.IPv6 {
	out := &api.IPv6{
		Since: r.Since, LastAdvert: r.LastAdvert, Router: r.Router, DHCPv6: r.DHCPv6,
		Prefixes: []string{}, Devices: []api.IPv6Device{},
	}
	for _, p := range r.Prefixes {
		out.Prefixes = append(out.Prefixes, p.String())
	}
	for _, d := range r.Devices {
		dev := api.IPv6Device{MAC: d.MAC, LastSeen: d.LastSeen, Addresses: []string{}}
		for _, a := range d.Addresses {
			dev.Addresses = append(dev.Addresses, a.String())
		}
		out.Devices = append(out.Devices, dev)
	}
	return out
}

// ipv6Allowed reports whether network protection's args allow IPv6
// (-ipv6, -ipv6=true): then it's no way around FLTR to report.
func ipv6Allowed(args []string) bool { return boolFlag(args, "ipv6") }

// steer6On reports whether network protection's args leave IPv6 steering
// (network -steer6) on: it is on by default, and off with -steer6=false,
// or with -ipv6=false, which blocks IPv6.
func steer6On(args []string) bool {
	return !setFalse(args, "steer6") && !setFalse(args, "ipv6")
}

// setFalse reports whether args last set the flag name to false (-ipv6=auto
// is not false).
func setFalse(args []string, name string) bool {
	off := false
	for _, a := range args {
		n, val, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if n != name {
			continue
		}
		off = false
		if hasVal {
			b, err := strconv.ParseBool(val)
			off = err == nil && !b
		}
	}
	return off
}

// boolFlag reports whether args set the boolean flag name (-name,
// -name=true); the last setting wins.
func boolFlag(args []string, name string) bool {
	on := false
	for _, a := range args {
		n, val, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if n != name {
			continue
		}
		on = true
		if hasVal {
			on, _ = strconv.ParseBool(val)
		}
	}
	return on
}
