package main

import (
	"context"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/netinfo"
)

// seq returns a currentPlace stand-in that reports the given places in
// turn, then the last one forever; a zero place means "nowhere".
func seq(ps ...place) func() (place, bool) {
	i := 0
	return func() (place, bool) {
		p := ps[min(i, len(ps)-1)]
		i++
		return p, p != place{}
	}
}

func TestWaitPlaceAndMove(t *testing.T) {
	defer func(d time.Duration) { oneArmedCheck = d }(oneArmedCheck)
	oneArmedCheck = time.Millisecond
	ctx := context.Background()
	one := place{iface: "br0", steer: true}
	bridged := place{iface: "br0"}

	// Two agreeing checks in a row are needed.
	if p, ok := waitPlace(ctx, seq(place{}, one, bridged, bridged), nil); !ok || p != bridged {
		t.Errorf("waitPlace = %v, %v; want %v", p, ok, bridged)
	}
	// A blip to nowhere or one odd check isn't a move; two checks elsewhere are.
	if p, ok := waitMove(ctx, one, seq(one, place{}, bridged, one, bridged, bridged)); !ok || p != bridged {
		t.Errorf("waitMove = %v, %v; want %v", p, ok, bridged)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if _, ok := waitMove(ctx, one, seq(one, place{}, one)); ok {
		t.Error("waitMove reported a move that didn't happen")
	}
}

func TestPlaceOf(t *testing.T) {
	br := netinfo.Bridge{Name: "br0", Ports: []string{"eth0", "eth1"}, Linked: []string{"eth0", "eth1"}}
	onBridge := func() (string, bool) { return "br0", true }
	nowhere := func() (string, bool) { return "", false }
	for _, tc := range []struct {
		name     string
		state    bridgeState
		oneArmed func() (string, bool)
		want     place
	}{
		{"in the wire, router alone on its port", bridgeState{Bridge: br, RouterPort: "eth0", InWire: true}, onBridge, place{iface: "br0"}},
		// Bridge filtering is off here, so steering must take over.
		{"both ports linked, devices on the router's side", bridgeState{Bridge: br, RouterPort: "eth0", RouterSide: []string{"aa:bb:cc:dd:ee:ff"}}, onBridge, place{iface: "br0", steer: true}},
		{"both ports linked, router's port not known yet", bridgeState{Bridge: br}, onBridge, place{iface: "br0", steer: true}},
		{"one port linked", bridgeState{Bridge: netinfo.Bridge{Name: "br0", Linked: []string{"eth0"}}}, onBridge, place{iface: "br0", steer: true}},
		{"not next to the router", bridgeState{}, nowhere, place{}},
	} {
		got, ok := placeOf(func() bridgeState { return tc.state }, tc.oneArmed)()
		if got != tc.want || ok != (tc.want != place{}) {
			t.Errorf("%s: place = %v, %v; want %v", tc.name, got, ok, tc.want)
		}
	}
}

func TestHasFlag(t *testing.T) {
	args := []string{"-targets=192.168.1.50", "--ech", "-ipv6"}
	for name, want := range map[string]bool{"targets": true, "ech": true, "ipv6": true, "i": false, "gw": false} {
		if got := hasFlag(args, name); got != want {
			t.Errorf("hasFlag(%q) = %v, want %v", name, got, want)
		}
	}
	if !hasFlag([]string{"-i", "eth1"}, "i") || !hasFlag([]string{"-i=eth1"}, "i") {
		t.Error("hasFlag misses -i")
	}
}
