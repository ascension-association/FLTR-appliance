package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/netinfo"
)

func TestLinkWatch(t *testing.T) {
	ports := []netinfo.Port{
		{Name: "eth0", Up: true, SpeedMbps: 1000, Duplex: "full", Loss: netinfo.PortLoss{Missed: 10}},
		{Name: "eth1"},
	}
	var softnet uint64 = 5
	var logs []string
	w := &linkWatch{
		ports:   func() []netinfo.Port { return ports },
		softnet: func() uint64 { return softnet },
		logf:    func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) },
	}

	w.check(time.Minute)
	want := []string{
		"link eth0: up at 1000 Mb/s full duplex",
		"link eth1: no link (no cable, or nothing at the other end)",
	}
	if strings.Join(logs, "\n") != strings.Join(want, "\n") {
		t.Fatalf("first check logged:\n%s", strings.Join(logs, "\n"))
	}

	logs = nil
	w.check(time.Minute)
	if len(logs) != 0 {
		t.Fatalf("nothing changed, but logged %q", logs)
	}

	logs = nil
	ports[0].SpeedMbps = 100
	ports[0].Loss = netinfo.PortLoss{Missed: 47, CRC: 3}
	softnet = 9
	w.check(time.Minute)
	got := strings.Join(logs, "\n")
	for _, s := range []string{
		"link eth0: now up at 100 Mb/s full duplex; slower than gigabit",
		"(was up at 1000 Mb/s full duplex)",
		"link eth0: in the last 1m0s, packets 37 missed (receive buffers full), 3 damaged (CRC errors: check the cable)",
		"kernel: in the last 1m0s, dropped 4 incoming packets",
	} {
		if !strings.Contains(got, s) {
			t.Errorf("missing %q in:\n%s", s, got)
		}
	}
}
