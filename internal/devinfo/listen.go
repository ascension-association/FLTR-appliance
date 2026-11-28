package devinfo

import (
	"context"
	"net"
	"net/netip"
	"time"
)

// Listener runs the multicast DNS and SSDP collectors on the home
// network's interface.
type Listener struct {
	Store *Store
	// Interface names the home network's interface, or "" while there's
	// none yet; the collectors move when it changes.
	Interface func() string
	// LookupMAC finds a device's MAC address from its IPv4 address (e.g. in
	// the neighbor table), or returns nil.
	LookupMAC func(netip.Addr) net.HardwareAddr
	// Self reports whether an address is this host's own, to ignore its
	// own announcements.
	Self func(netip.Addr) bool
	Logf func(format string, args ...any)
}

// recheck is how often the collectors check Interface.
var recheck = 15 * time.Second

// queryEvery is how often FLTR asks the network with mDNS and SSDP, after
// asking at the start; devices also announce themselves when they join.
var queryEvery = 10 * time.Minute

// Run runs the mDNS and SSDP collectors until ctx ends.
func (l *Listener) Run(ctx context.Context) {
	done := make(chan struct{})
	for _, serve := range []func(context.Context, *net.Interface) error{l.serveMDNS, l.serveSSDP} {
		go func() {
			defer func() { done <- struct{}{} }()
			l.onInterface(ctx, serve)
		}()
	}
	<-done
	<-done
}

// onInterface runs serve on Interface's interface, restarting it there
// when the interface changes, until ctx ends.
func (l *Listener) onInterface(ctx context.Context, serve func(context.Context, *net.Interface) error) {
	for ctx.Err() == nil {
		name := l.Interface()
		ifi, err := net.InterfaceByName(name)
		if name == "" || err != nil {
			if !sleep(ctx, recheck) {
				return
			}
			continue
		}
		sctx, cancel := context.WithCancel(ctx)
		go func() {
			t := time.NewTicker(recheck)
			defer t.Stop()
			for {
				select {
				case <-sctx.Done():
					return
				case <-t.C:
					if l.Interface() != name {
						cancel()
						return
					}
				}
			}
		}()
		if err := serve(sctx, ifi); err != nil && l.Logf != nil && ctx.Err() == nil {
			l.Logf("devinfo: %v", err)
		}
		cancel()
		if !sleep(ctx, recheck) {
			return
		}
	}
}

// device returns the MAC address for ip, if known, and whether ip is a
// device to record (not this host, and an IPv4 address).
func (l *Listener) device(ip netip.Addr) (net.HardwareAddr, bool) {
	ip = ip.Unmap()
	if !ip.Is4() || ip.IsUnspecified() || ip.IsLoopback() || (l.Self != nil && l.Self(ip)) {
		return nil, false
	}
	if l.LookupMAC == nil {
		return nil, true
	}
	return l.LookupMAC(ip), true
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// closeOnDone closes c when ctx ends, to end a blocked read.
func closeOnDone(ctx context.Context, c interface{ Close() error }) {
	go func() {
		<-ctx.Done()
		c.Close()
	}()
}
