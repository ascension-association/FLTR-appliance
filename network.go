package main

import (
	"context"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/filter"
	"github.com/ascension-association/FLTR-appliance/internal/netinfo"
	"github.com/ascension-association/FLTR-appliance/internal/network"
)

// oneArmedCheck is how long the appliance must keep looking like it sits next
// to the router (or in the wire, bridging) before -network=auto starts
// network protection there. A router can look one-armed briefly at boot,
// before its LAN interface has an address, and network protection there
// would steer the uplink's network.
var oneArmedCheck = 15 * time.Second

// stuckChecks is how many checks in a row must find nowhere network
// protection belongs before it's reported as waiting.
const stuckChecks = 4

// place is where network protection runs: on which interface, and whether
// it steers the LAN's traffic there with ARP (a one-interface appliance) or finds
// it already crossing the appliance (bridge mode).
type place struct {
	iface string
	steer bool
}

func (p place) String() string {
	if p.steer {
		return "one-interface appliance on " + p.iface
	}
	return "bridge mode on " + p.iface
}

// currentPlace returns a func reporting where network protection belongs
// right now, according to t.
func currentPlace(t *topology) func() (place, bool) {
	return placeOf(t.state, netinfo.OneArmed)
}

// placeOf is currentPlace with where the appliance sits (topology.state) and
// its one interface next to the router (netinfo.OneArmed) given.
//
// Bridge mode needs the router alone on its port. A bridge with both ports
// linked that isn't in the wire (devices on the router's side, or the
// router's port not known yet) steers like a one-interface appliance: the
// bridge watcher turns bridge filtering off there, so without steering
// nothing would filter at all.
func placeOf(state func() bridgeState, oneArmed func() (string, bool)) func() (place, bool) {
	return func() (place, bool) {
		if s := state(); s.InWire {
			return place{iface: s.Name}, true
		}
		if iface, ok := oneArmed(); ok {
			return place{iface: iface, steer: true}, true
		}
		return place{}, false
	}
}

// superviseNetwork runs network protection until ctx ends. With auto, it
// first waits until this appliance is a one-interface appliance next to the router or a
// bridge in the wire (according to t), runs it there (on that interface
// unless args name one, without ARP steering when bridging), and restarts it
// when the appliance moves from one to the other: a second cable plugged in, or
// one pulled. report, if set, is told what runs: protSteering, protBridge,
// protWaiting while it can't start, or protManual without auto. blocks, if
// set, receives the DNS lookups it blocks, and events what it reports about
// the home network.
func superviseNetwork(ctx context.Context, auto bool, args []string, t *topology, report func(state string), blocks func(network.BlockEvent), events func(network.NetEvent)) {
	if report == nil {
		report = func(string) {}
	}
	exe, err := os.Executable()
	if err != nil {
		log.Printf("network: %v", err)
		return
	}
	if !auto {
		report(protManual)
		runNetwork(ctx, exe, args, blocks, events)
		return
	}
	cur := currentPlace(t)
	for {
		p, ok := waitPlace(ctx, cur, func() { report(protWaiting) })
		if !ok {
			return
		}
		a := args
		if !p.steer && !hasFlag(a, "steer") {
			a = append([]string{"-steer=false"}, a...)
		}
		if !hasFlag(a, "i") {
			a = append([]string{"-i", p.iface}, a...)
		}
		if p.steer {
			report(protSteering)
		} else {
			report(protBridge)
		}
		runCtx, stop := context.WithCancel(ctx)
		moved := make(chan place, 1)
		go func() {
			if np, ok := waitMove(runCtx, p, cur); ok {
				moved <- np
				stop()
			}
		}()
		runNetwork(runCtx, exe, a, blocks, events)
		stop()
		if ctx.Err() != nil {
			return
		}
		select {
		case np := <-moved:
			log.Printf("network protection: the appliance changed from %s to %s; restarting it", p, np)
		default:
		}
	}
}

func runNetwork(ctx context.Context, exe string, args []string, blocks func(network.BlockEvent), events func(network.NetEvent)) {
	log.Printf("starting network protection %s", strings.Join(args, " "))
	s := network.Supervisor{
		Socket: network.SocketName,
		Command: func() *exec.Cmd {
			return exec.Command(exe, append([]string{"network", "-supervised"}, args...)...)
		},
		Logf:    log.Printf,
		Backoff: 10 * time.Second,
		Blocks:  blocks,
		Events:  events,
	}
	s.Run(ctx)
}

// waitPlace returns where network protection belongs once two checks
// oneArmedCheck apart agree, or false if ctx ends first. It calls stuck, if
// set, once stuckChecks checks in a row have found nowhere it belongs:
// longer than an appliance takes to get its address at boot.
func waitPlace(ctx context.Context, cur func() (place, bool), stuck func()) (place, bool) {
	logged := false
	misses := 0
	var prev place
	for {
		p, ok := cur()
		switch {
		case ok && p == prev:
			return p, true
		case ok:
			prev, misses = p, 0
		default:
			prev = place{}
			if misses++; misses == stuckChecks && stuck != nil {
				stuck()
			}
			if !logged {
				log.Printf("network protection not started: this appliance doesn't look like a one-interface appliance next to the router, or a bridge between the router and the LAN (-network=on starts it anyway)")
				logged = true
			}
		}
		if !sleepCtx(ctx, oneArmedCheck) {
			return place{}, false
		}
	}
}

// waitMove returns once the appliance has been somewhere other than p (and
// somewhere network protection belongs) on two checks in a row. Losing its
// place entirely, for example while the default route is briefly gone, isn't
// a move: network protection keeps running.
func waitMove(ctx context.Context, p place, cur func() (place, bool)) (place, bool) {
	var prev place
	for sleepCtx(ctx, oneArmedCheck) {
		np, ok := cur()
		switch {
		case !ok || np == p:
			prev = place{}
		case np == prev:
			return np, true
		default:
			prev = np
		}
	}
	return place{}, false
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// hasFlag reports whether args set the flag name.
func hasFlag(args []string, name string) bool {
	for _, a := range args {
		a = strings.TrimLeft(a, "-")
		if a == name || strings.HasPrefix(a, name+"=") {
			return true
		}
	}
	return false
}

// checkSite asks network protection what a device looking up site gets, for
// the app API.
func checkSite(site string) (filter.SiteCheck, error) {
	return network.CheckSite(network.SocketName, site)
}
