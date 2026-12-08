package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/netinfo"
)

// linkWatch logs the appliance's network ports: each port's link at start
// and whenever it changes, and the packets any port or the kernel lost in
// the last interval. A port that linked below gigabit, or that drops bursts
// of packets, slows downloads through the appliance, and this is where it
// shows (`ramekin logs fltr`).
type linkWatch struct {
	ports   func() []netinfo.Port
	softnet func() uint64
	logf    func(format string, args ...any)

	links   map[string]string // port -> describeLink, as last logged
	loss    map[string]netinfo.PortLoss
	dropped uint64
}

func newLinkWatch(logf func(string, ...any)) *linkWatch {
	return &linkWatch{ports: netinfo.Ports, softnet: netinfo.SoftnetDropped, logf: logf}
}

func (w *linkWatch) run(ctx context.Context, every time.Duration) {
	w.check(every)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.check(every)
		}
	}
}

// check logs link changes and new losses since the previous check. The
// first check logs every port's link and only records the loss counters.
func (w *linkWatch) check(every time.Duration) {
	first := w.links == nil
	if first {
		w.links, w.loss = map[string]string{}, map[string]netinfo.PortLoss{}
	}
	for _, p := range w.ports() {
		link := describeLink(p)
		if prev, ok := w.links[p.Name]; !ok || prev != link {
			if ok {
				w.logf("link %s: now %s (was %s)", p.Name, link, prev)
			} else {
				w.logf("link %s: %s", p.Name, link)
			}
			w.links[p.Name] = link
		}
		if prev, ok := w.loss[p.Name]; ok {
			if s := describeLoss(p.Loss.Sub(prev)); s != "" {
				w.logf("link %s: in the last %s, %s", p.Name, every, s)
			}
		}
		w.loss[p.Name] = p.Loss
	}
	n := w.softnet()
	if !first && n > w.dropped {
		w.logf("kernel: in the last %s, dropped %d incoming packets (a CPU's input backlog was full)", every, n-w.dropped)
	}
	w.dropped = n
}

func describeLink(p netinfo.Port) string {
	if !p.Up {
		return "no link (no cable, or nothing at the other end)"
	}
	if p.SpeedMbps == 0 {
		return "up, speed unknown"
	}
	s := fmt.Sprintf("up at %d Mb/s", p.SpeedMbps)
	if p.Duplex != "" {
		s += " " + p.Duplex + " duplex"
	}
	switch {
	case p.Duplex == "half":
		s += "; half duplex loses packets under load: check the cable and the port at the other end"
	case p.SpeedMbps < 1000:
		s += "; slower than gigabit, which slows downloads through the appliance: check the cable (all 8 wires are needed for gigabit) and the port at the other end"
	}
	return s
}

// describeLoss says which packets were lost, or "" for none.
func describeLoss(l netinfo.PortLoss) string {
	var parts []string
	add := func(n uint64, what string) {
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, what))
		}
	}
	add(l.Missed, "missed (receive buffers full)")
	add(l.Over, "lost to receive ring overflow")
	add(l.FIFO, "lost to receive FIFO overflow")
	add(l.Dropped, "dropped on receive")
	add(l.CRC, "damaged (CRC errors: check the cable)")
	add(l.Frame, "malformed (frame errors)")
	add(l.TxDropped, "dropped on send")
	add(l.TxErrors, "failed to send")
	if len(parts) == 0 {
		return ""
	}
	return "packets " + strings.Join(parts, ", ")
}
