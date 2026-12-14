package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// aliveFile is where fltr's main loop records, every second, that it and
// the parts it relies on are still working, for `fltr health`. A health
// check that only saw the process up would pass while fltr hung, like a
// watchdog reset from a timer that keeps firing while the main loop is
// stuck: then the home loses its internet (failing closed) or its
// protection (failing open) until someone notices.
func aliveFile(readyFile string) string { return filepath.Join(filepath.Dir(readyFile), "alive") }

// alive is what aliveFile holds.
type alive struct {
	// Time is when the main loop last wrote it.
	Time time.Time `json:"time"`
	// HandlingSince is when the packet the engine has been on longest
	// arrived, if it's on one.
	HandlingSince time.Time `json:"handling_since,omitzero"`
	// Queues are fltr's NFQUEUE numbers, in queue mode.
	Queues []uint16 `json:"queues,omitempty"`
	// DNS is the address of network protection's resolver, and DNSName a
	// name it answers itself, when it should be answering.
	DNS     string `json:"dns,omitempty"`
	DNSName string `json:"dns_name,omitempty"`
}

// How long each part may stall before fltr counts as unhealthy.
const (
	maxAliveAge    = 20 * time.Second
	maxHandling    = 10 * time.Second
	maxQueued      = 2048 // of nfqueue's 4096
	dnsProbeWait   = 2 * time.Second
	dnsProbeTries  = 2
	nfqueueProcNet = "/proc/net/netfilter/nfnetlink_queue"
)

// handling tracks the packets the engine is on, one per receiver: each
// holds the arrival time (Unix nanoseconds) of its packet, or 0.
type handling struct{ busy []atomic.Int64 }

func newHandling(n int) *handling { return &handling{busy: make([]atomic.Int64, n)} }

func (h *handling) start(i int, t time.Time) { h.busy[i].Store(t.UnixNano()) }
func (h *handling) done(i int)               { h.busy[i].Store(0) }

// since returns when the packet the engine has been on longest arrived,
// or the zero time.
func (h *handling) since() time.Time {
	var oldest int64
	for i := range h.busy {
		if t := h.busy[i].Load(); t != 0 && (oldest == 0 || t < oldest) {
			oldest = t
		}
	}
	if oldest == 0 {
		return time.Time{}
	}
	return time.Unix(0, oldest)
}

// writeAlive replaces path with a, atomically.
func writeAlive(path string, a alive) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// checkAlive reports why fltr isn't healthy by a's account at now, or nil.
// queued reports how many packets wait in an NFQUEUE; probe asks the
// resolver at addr for name.
func checkAlive(a alive, now time.Time, queued func(uint16) (int, bool), probe func(addr, name string) error) error {
	if age := now.Sub(a.Time); age > maxAliveAge {
		return fmt.Errorf("fltr's main loop hasn't reported for %v", age.Round(time.Second))
	}
	if !a.HandlingSince.IsZero() {
		if d := now.Sub(a.HandlingSince); d > maxHandling {
			return fmt.Errorf("packet handling is stuck: one packet for %v", d.Round(time.Second))
		}
	}
	for _, q := range a.Queues {
		if n, ok := queued(q); ok && n >= maxQueued {
			return fmt.Errorf("nfqueue %d has %d packets waiting: fltr isn't keeping up", q, n)
		}
	}
	if a.DNS != "" && a.DNSName != "" {
		if err := probe(a.DNS, a.DNSName); err != nil {
			return fmt.Errorf("network protection's resolver at %s doesn't answer: %w", a.DNS, err)
		}
	}
	return nil
}

// nfqueueWaiting reads how many packets wait in queue num, from the
// kernel's NFQUEUE table, if it's there.
func nfqueueWaiting(num uint16) (int, bool) {
	f, err := os.Open(nfqueueProcNet)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	return parseNfqueueWaiting(bufio.NewScanner(f), num)
}

// parseNfqueueWaiting finds queue num in /proc/net/netfilter/nfnetlink_queue
// lines: queue number, peer port id, packets waiting, ...
func parseNfqueueWaiting(sc *bufio.Scanner, num uint16) (int, bool) {
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 {
			continue
		}
		q, err1 := strconv.Atoi(f[0])
		n, err2 := strconv.Atoi(f[2])
		if err1 == nil && err2 == nil && q == int(num) {
			return n, true
		}
	}
	return 0, false
}

// probeDNS asks the resolver at addr for name's A record; any answer, even
// an error code, shows it's answering. A local name is answered by the
// resolver itself, so this doesn't depend on the internet.
func probeDNS(addr, name string) error {
	if host, port, err := net.SplitHostPort(addr); err == nil && (host == "" || host == "0.0.0.0" || host == "::") {
		addr = net.JoinHostPort("127.0.0.1", port)
	}
	c := &dns.Client{Timeout: dnsProbeWait}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	var err error
	for range dnsProbeTries {
		if _, _, err = c.Exchange(m, addr); err == nil {
			return nil
		}
	}
	return err
}

// networkDNS returns the resolver address network protection runs with,
// from its arguments (-dns, default ":53"); "" when it's off.
func networkDNS(args []string) string { return flagValue(args, "dns", ":53") }

// flagValue returns the last value args give flag name (-name=v, -name v,
// or with --), or def.
func flagValue(args []string, name, def string) string {
	v := def
	for i, a := range args {
		a = strings.TrimLeft(a, "-")
		switch {
		case strings.HasPrefix(a, name+"="):
			v = strings.TrimPrefix(a, name+"=")
		case a == name && i+1 < len(args):
			v = args[i+1]
		}
	}
	return v
}
