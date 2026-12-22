package main

import (
	"bytes"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/netinfo"
	"github.com/mdlayher/arp"
)

// Bridge mode: the appliance sits in the wire between the router and the LAN, with
// both ports in a Linux bridge (br0) that carries its own address. Bridged
// frames skip the IP stack, so fltr's forward chain sees them only through
// br_netfilter (CONFIG_BRIDGE_NETFILTER), with these sysctls on.

const bridgeSysctlDir = "/proc/sys/net/bridge"

var bridgeSysctls = []string{"bridge-nf-call-iptables", "bridge-nf-call-ip6tables"}

// routerSideHold is how long a device seen on the router's side of the
// bridge keeps the appliance steering. A device there that goes quiet ages out of
// the bridge's table in about five minutes, but its traffic could still go
// straight to the router once it wakes; it's dropped sooner if it shows up on
// another port.
const routerSideHold = 24 * time.Hour

// bridgeState is where the appliance sits when its uplink is a bridge.
type bridgeState struct {
	netinfo.Bridge          // Name is "" when the uplink isn't a bridge
	RouterPort     string   // the port the router was learned on, "" if unknown
	RouterSide     []string // MACs of other devices seen on RouterPort within routerSideHold
	// InWire is bridge mode: two ports linked, and the router alone on its
	// side, so every device's traffic crosses the appliance without steering.
	InWire bool
}

// topology works out bridgeState from the bridge's forwarding table. Two
// linked ports don't make bridge mode on their own: a device plugged into
// the second port while the household stays connected to the router would
// then stop steering and leave everyone but that device unprotected. So the
// appliance counts as in the wire only while nothing but the router is on the
// router's side; otherwise it keeps steering every device, including those
// on the second port.
type topology struct {
	uplink  func() (netinfo.Bridge, netip.Addr, bool) // netinfo.UplinkBridge
	learned func(netinfo.Bridge) ([]netinfo.Learned, error)
	// gatewayMAC finds the router's MAC: from the neighbor table, or by
	// asking the router (which also teaches the bridge its port) when ask.
	gatewayMAC func(iface string, gw netip.Addr, ask bool) net.HardwareAddr
	now        func() time.Time

	mu         sync.Mutex
	routerSide map[string]time.Time // MAC -> last seen on the router's side
}

func newTopology() *topology {
	return &topology{
		uplink:     netinfo.UplinkBridge,
		learned:    netinfo.Bridge.Learned,
		gatewayMAC: gatewayMAC,
		now:        time.Now,
	}
}

// state reports where the appliance sits now.
func (t *topology) state() bridgeState {
	b, gw, ok := t.uplink()
	if !ok {
		return bridgeState{}
	}
	s := bridgeState{Bridge: b}
	if len(b.Linked) < 2 {
		return s
	}
	gwMAC, learned := t.locateRouter(b, gw)
	for _, l := range learned {
		if bytes.Equal(l.MAC, gwMAC) {
			s.RouterPort = l.Port
		}
	}
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.routerSide == nil {
		t.routerSide = map[string]time.Time{}
	}
	if s.RouterPort != "" {
		for _, l := range learned {
			switch mac := l.MAC.String(); {
			case bytes.Equal(l.MAC, gwMAC):
			case l.Port == s.RouterPort:
				t.routerSide[mac] = now
			default:
				delete(t.routerSide, mac) // moved behind the appliance
			}
		}
	}
	for mac, at := range t.routerSide {
		if now.Sub(at) >= routerSideHold {
			delete(t.routerSide, mac)
		} else {
			s.RouterSide = append(s.RouterSide, mac)
		}
	}
	slices.Sort(s.RouterSide)
	s.InWire = s.RouterPort != "" && len(s.RouterSide) == 0
	return s
}

// locateRouter returns the router's MAC and the bridge's learned devices,
// asking the router for its MAC if the bridge doesn't know its port: after
// a quiet spell, or before the appliance has talked to it.
func (t *topology) locateRouter(b netinfo.Bridge, gw netip.Addr) (net.HardwareAddr, []netinfo.Learned) {
	var mac net.HardwareAddr
	var learned []netinfo.Learned
	for _, ask := range []bool{false, true} {
		if mac = t.gatewayMAC(b.Name, gw, ask); mac == nil {
			continue
		}
		var err error
		if learned, err = t.learned(b); err != nil {
			return nil, nil
		}
		for _, l := range learned {
			if bytes.Equal(l.MAC, mac) {
				return mac, learned
			}
		}
	}
	return mac, learned
}

// gatewayMAC is topology.gatewayMAC on the host.
func gatewayMAC(iface string, gw netip.Addr, ask bool) net.HardwareAddr {
	if !ask {
		return netinfo.NeighborMAC(gw, iface)
	}
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil
	}
	c, err := arp.Dial(ifi)
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	mac, err := c.Resolve(gw)
	if err != nil {
		return nil
	}
	return mac
}

// setBridgeFilter turns on (or off) passing bridged IPv4 and IPv6 traffic
// through the inet nftables hooks, and checks that it took effect.
//
// It's on only in bridge mode. Otherwise network protection routes steered
// traffic in and out of the bridge, and br_netfilter can then lose most of
// those routed packets on the way out (seen on the R76S's 7.3.1 kernel), so
// it's turned off.
func setBridgeFilter(dir string, on bool) error {
	if _, err := os.Stat(dir); err != nil {
		if !on {
			return nil // no br_netfilter: nothing to turn off
		}
		return fmt.Errorf("%s is missing: the kernel needs CONFIG_BRIDGE_NETFILTER=y", dir)
	}
	v := "0"
	if on {
		v = "1"
	}
	for _, name := range bridgeSysctls {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(v+"\n"), 0o644); err != nil {
			return fmt.Errorf("setting %s to %s: %w", name, v, err)
		}
		if b, err := os.ReadFile(p); err != nil || strings.TrimSpace(string(b)) != v {
			return fmt.Errorf("%s=%s did not take effect", name, v)
		}
	}
	return nil
}

// bridgeWatch keeps bridged traffic visible to fltr and logs when the appliance
// moves in or out of bridge mode (a second cable plugged in or pulled).
type bridgeWatch struct {
	dir   string             // bridge sysctls; bridgeSysctlDir
	state func() bridgeState // topology.state
	logf  func(format string, args ...any)
	// routerSide, if set, is called when both ports become linked while
	// devices are on the router's side, so the appliance keeps steering.
	routerSide func(s bridgeState)
	// running, if set, reports what network protection runs now
	// (protection.state). While it's still bridge mode, bridge filtering
	// stays on after the appliance leaves the wire, until steering takes over.
	running func() string
	last    string // last state logged
}

func newBridgeWatch(t *topology) *bridgeWatch {
	return &bridgeWatch{dir: bridgeSysctlDir, state: t.state, logf: log.Printf}
}

// check turns bridge filtering on in bridge mode and off otherwise. It fails
// only in bridge mode when filtering can't be turned on: bridged traffic
// would then pass unfiltered, so fltr refuses to run (and its health check
// fails) rather than look healthy.
func (w *bridgeWatch) check() error {
	s := w.state()
	var msg string
	var err error
	// Out of the wire, steering replaces bridge filtering, but only once it
	// runs: until then bridged traffic would cross the appliance unfiltered.
	keep := s.Name != "" && !s.InWire && w.running != nil && w.running() == protBridge
	if s.Name != "" {
		err = setBridgeFilter(w.dir, s.InWire || keep)
	}
	linked := strings.Join(s.Linked, " and ")
	switch {
	case s.Name == "":
		msg = ""
	case s.InWire && err != nil:
		return fmt.Errorf("bridge mode: %s bridges %s, but bridged traffic can't be filtered: %v", s.Name, linked, err)
	case s.InWire:
		msg = fmt.Sprintf("bridge mode: %s bridges %s, with the router alone on %s; filtering bridged traffic", s.Name, linked, s.RouterPort)
	case len(s.Linked) >= 2:
		why := "the router's port isn't known yet"
		if s.RouterPort != "" {
			why = "devices are connected on the router's side (" + s.RouterPort + ")"
		}
		msg = fmt.Sprintf("%s bridges %s, but %s, so it works like a one-interface appliance and steers every device", s.Name, linked, why)
	default:
		msg = fmt.Sprintf("%s has %d of its ports linked, so it works like a one-interface appliance; plug in a second cable for bridge mode", s.Name, len(s.Linked))
	}
	switch {
	case keep && err != nil:
		msg += fmt.Sprintf("; keeping bridge filtering on until steering starts failed, so bridged traffic may pass unfiltered: %v", err)
	case keep:
		msg += "; bridge filtering stays on until steering starts"
	case s.Name != "" && !s.InWire && err != nil:
		msg += fmt.Sprintf("; turning off bridge filtering failed, so steered traffic may be lost: %v", err)
	}
	if msg != w.last {
		if msg == "" {
			w.logf("bridge mode off: the uplink is no longer a bridge")
		} else {
			w.logf("%s", msg)
		}
		if len(s.Linked) >= 2 && len(s.RouterSide) > 0 && w.routerSide != nil {
			w.routerSide(s)
		}
		w.last = msg
	}
	return nil
}
