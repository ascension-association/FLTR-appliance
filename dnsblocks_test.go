package main

import (
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
	"github.com/ascension-association/FLTR-appliance/internal/network"
	"github.com/ascension-association/FLTR-appliance/internal/policy"
)

func TestDNSBlockEntry(t *testing.T) {
	var b policy.Builder
	if err := b.Parse(strings.NewReader("ip 192.168.1.10 user=alice allow=2h\n")); err != nil {
		t.Fatal(err)
	}
	p := b.Policy()
	at := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	ev := network.BlockEvent{Time: at, Client: "192.168.1.10", Host: "www.bet.example", Entry: "bet.example", List: "HaGeZi Gambling", Category: "Gambling"}
	e := dnsBlockEntry(ev, p)
	if e.User != "alice" || e.Reason != "blocklist" || e.Proto != "dns" || e.Host != "www.bet.example" ||
		e.List != "HaGeZi Gambling" || e.Category != "Gambling" || e.Entry != "bet.example" || !e.Time.Equal(at) {
		t.Errorf("entry = %+v", e)
	}
	ev.Allowed = true
	if e := dnsBlockEntry(ev, p); e.Reason != "allowed" {
		t.Errorf("allowed lookup: reason %q, want allowed", e.Reason)
	}
	ev.Allowed = false
	ev.Client = "192.168.1.99"
	if e := dnsBlockEntry(ev, p); e.User != "" {
		t.Errorf("unmatched device got user %q", e.User)
	}
	if dnsBlockLogger(nil, nil) != nil {
		t.Error("logger without a block log")
	}
}

func TestDNSBlockEntryProxy(t *testing.T) {
	e := dnsBlockEntry(network.BlockEvent{
		Client: "192.168.1.10", Host: "5.6.7.8", List: "FireHOL Anonymous", Category: "VPNs & proxies",
		Proxy: true, Proto: "udp", Port: 51820,
	}, nil)
	if e.Proto != "udp" || e.Server != "5.6.7.8" || e.ServerPort != 51820 || e.Class != "Anonymous proxy" ||
		e.Reason != blocklog.ReasonBlocklist || e.List != "FireHOL Anonymous" || e.Category != "VPNs & proxies" {
		t.Errorf("entry = %+v", e)
	}
}
