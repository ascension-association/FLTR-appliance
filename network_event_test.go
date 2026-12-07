package main

import (
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/network"
)

func TestProtectionNetworkEvents(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	p := newProtection(t.TempDir(), func() time.Time { return now })

	rival := network.NetEvent{Kind: network.EventSteerConflict, MAC: "02:00:00:00:00:99"}
	p.network(rival)
	p.network(rival) // network protection restarted and found it again
	p.network(network.NetEvent{Kind: network.EventLargeNetwork, Subnet: "10.0.0.0/16", Hosts: 65534})
	p.network(network.NetEvent{Kind: network.EventLargeNetwork, Hosts: 1024, Full: true})
	p.network(network.NetEvent{Kind: "something_new"})

	_, evs := p.report() // newest first
	if got := kinds(evs); got != "large_network,large_network,steer_conflict" {
		t.Fatalf("events %s", got)
	}
	if !strings.Contains(evs[2].Message, "02:00:00:00:00:99") || !strings.Contains(evs[1].Message, "10.0.0.0/16") || !strings.Contains(evs[0].Message, "1024 devices") {
		t.Errorf("messages: %q", []string{evs[0].Message, evs[1].Message, evs[2].Message})
	}
	// Another rival is news.
	p.network(network.NetEvent{Kind: network.EventSteerConflict, MAC: "02:00:00:00:00:98"})
	if _, evs := p.report(); len(evs) != 4 {
		t.Errorf("%d events, want a second steer_conflict", len(evs))
	}
}
