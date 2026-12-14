package main

import (
	"bufio"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/filter"
)

func TestCheckAlive(t *testing.T) {
	now := time.Date(2026, 12, 14, 20, 0, 0, 0, time.UTC)
	queued := map[uint16]int{0: 3, 1: 0}
	waiting := func(q uint16) (int, bool) { n, ok := queued[q]; return n, ok }
	dnsDown := false
	probe := func(addr, name string) error {
		if addr != ":53" || name != "fltr.home" {
			t.Errorf("probed %s for %s", addr, name)
		}
		if dnsDown {
			return errors.New("i/o timeout")
		}
		return nil
	}
	ok := alive{Time: now.Add(-time.Second), Queues: []uint16{0, 1}, DNS: ":53", DNSName: "fltr.home"}
	if err := checkAlive(ok, now, waiting, probe); err != nil {
		t.Fatalf("healthy: %v", err)
	}
	// Briefly on a packet is normal.
	a := ok
	a.HandlingSince = now.Add(-50 * time.Millisecond)
	if err := checkAlive(a, now, waiting, probe); err != nil {
		t.Fatalf("on a packet: %v", err)
	}
	for name, c := range map[string]struct {
		a    alive
		want string
	}{
		"main loop stuck": {alive{Time: now.Add(-time.Minute)}, "main loop"},
		"packet stuck":    {alive{Time: now, HandlingSince: now.Add(-30 * time.Second)}, "packet handling is stuck"},
		"queue backed up": {alive{Time: now, Queues: []uint16{1}}, "nfqueue 1 has 4096"},
	} {
		queued[1] = 0
		if name == "queue backed up" {
			queued[1] = 4096
		}
		if err := checkAlive(c.a, now, waiting, probe); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	queued[1] = 0
	dnsDown = true
	if err := checkAlive(ok, now, waiting, probe); err == nil || !strings.Contains(err.Error(), "resolver") {
		t.Errorf("resolver down: %v", err)
	}
	// No resolver to check (network protection off or waiting): not probed.
	a = ok
	a.DNS = ""
	if err := checkAlive(a, now, waiting, probe); err != nil {
		t.Errorf("no resolver: %v", err)
	}
}

func TestHandling(t *testing.T) {
	h := newHandling(2)
	if !h.since().IsZero() {
		t.Fatal("idle receivers report a packet")
	}
	t1, t2 := time.Unix(100, 0), time.Unix(50, 0)
	h.start(0, t1)
	h.start(1, t2)
	if got := h.since(); !got.Equal(t2) {
		t.Fatalf("since = %v, want the older %v", got, t2)
	}
	h.done(1)
	h.done(0)
	if !h.since().IsZero() {
		t.Fatal("done receivers still report a packet")
	}
}

func TestParseNfqueueWaiting(t *testing.T) {
	proc := "    0  23181     5 2 65535     0     0   1234  1\n    1  23182  4096 2 65535    17     0   9999  1\n"
	for q, want := range map[uint16]int{0: 5, 1: 4096} {
		n, ok := parseNfqueueWaiting(bufio.NewScanner(strings.NewReader(proc)), q)
		if !ok || n != want {
			t.Errorf("queue %d: %d %v, want %d", q, n, ok, want)
		}
	}
	if _, ok := parseNfqueueWaiting(bufio.NewScanner(strings.NewReader(proc)), 7); ok {
		t.Error("found a queue that isn't there")
	}
}

func TestFlagValue(t *testing.T) {
	args := []string{"-i", "eth0", "--dns=127.0.0.1:5353", "-local-name", "fltr.home,my.fltr.us"}
	if got := networkDNS(args); got != "127.0.0.1:5353" {
		t.Errorf("dns = %q", got)
	}
	if got := networkDNS(nil); got != ":53" {
		t.Errorf("default dns = %q", got)
	}
	if got := flagValue(args, "local-name", ""); got != "fltr.home,my.fltr.us" {
		t.Errorf("local-name = %q", got)
	}
}

func TestWriteAlive(t *testing.T) {
	path := aliveFile(filepath.Join(t.TempDir(), "ready"))
	if err := writeAlive(path, alive{Time: time.Unix(1, 0)}); err != nil {
		t.Fatal(err)
	}
}

// probeDNS against FLTR's own resolver, with no internet: the local name is
// answered by the resolver itself, so the probe passes; a closed port fails.
func TestProbeDNS(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()
	ss := filter.NewSafeSearch("127.0.0.1:1") // an upstream that never answers
	ss.SetLocalNames([]string{"fltr.home"}, func() netip.Addr { return netip.MustParseAddr("192.168.1.2") })
	if _, err := ss.Start(addr); err != nil {
		t.Skipf("can't start a resolver here: %v", err)
	}
	if err := probeDNS(addr, "fltr.home"); err != nil {
		t.Fatalf("probe: %v", err)
	}
	_, port, _ := net.SplitHostPort(addr)
	if err := probeDNS(":"+port, "fltr.home"); err != nil {
		t.Fatalf("probe on the wildcard address: %v", err)
	}
	closed, _ := net.ListenPacket("udp", "127.0.0.1:0")
	dead := closed.LocalAddr().String()
	closed.Close()
	if err := probeDNS(dead, "fltr.home"); err == nil {
		t.Fatal("a resolver that isn't there passed")
	}
}
