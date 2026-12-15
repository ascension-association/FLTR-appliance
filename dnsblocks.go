package main

import (
	"log"
	"net/netip"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
	"github.com/ascension-association/FLTR-appliance/internal/network"
	"github.com/ascension-association/FLTR-appliance/internal/policy"
)

// dnsBlockLogger returns the func that writes the DNS lookups network
// protection blocks to the block log, with the user whose device it was, so
// the app can show who was blocked from what, and by which list. It returns
// nil without a block log.
func dnsBlockLogger(blocks *blockSink, pol func() *policy.Policy) func(network.BlockEvent) {
	if !blocks.enabled() {
		return nil
	}
	return func(ev network.BlockEvent) {
		if err := blocks.Write(dnsBlockEntry(ev, pol())); err != nil {
			log.Printf("writing block log: %v", err)
		}
	}
}

func dnsBlockEntry(ev network.BlockEvent, p *policy.Policy) blocklog.Entry {
	e := blocklog.Entry{
		Time: ev.Time, Proto: "dns", Client: ev.Client, ServerPort: 53, Class: "DNS",
		Host: ev.Host, Reason: blocklog.ReasonBlocklist, List: ev.List, Category: ev.Category, Entry: ev.Entry,
	}
	if ev.Allowed {
		e.Reason = blocklog.ReasonAllowed
	}
	if ev.Proxy {
		// A connection to an anonymous proxy, not a lookup.
		e.Proto, e.ServerPort, e.Class, e.Server = ev.Proto, ev.Port, "Anonymous proxy", ev.Host
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	ip, err := netip.ParseAddr(ev.Client)
	if err != nil {
		return e
	}
	mac := lookupARP(ip)
	if mac != nil {
		e.MAC = mac.String()
	}
	if p != nil {
		if m, ok := p.Match(ip, mac, ""); ok {
			e.User = m.User
		}
	}
	return e
}
