package steer

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/mdlayher/arp"
	"github.com/mdlayher/ethernet"
)

// MaxScanHosts is the most addresses DiscoverClients scans: a /22. Most
// home networks are a /24 (254 addresses). On a larger subnet, scanning
// every address would flood it with ARP requests every rescan, so FLTR
// steers only the devices it hears announce themselves there.
const MaxScanHosts = 1022

// scanGap is the pause between two ARP requests: a /22 takes about 2s.
const scanGap = 2 * time.Millisecond

// TooLargeError is DiscoverClients' error for a subnet with more than
// MaxScanHosts addresses.
type TooLargeError struct {
	Prefix netip.Prefix
	Hosts  int
}

func (e *TooLargeError) Error() string {
	return fmt.Sprintf("subnet %s has %d addresses, more than the %d FLTR scans", e.Prefix.Masked(), e.Hosts, MaxScanHosts)
}

// hostCount returns how many host addresses p has.
func hostCount(p netip.Prefix) int {
	switch bits := 32 - p.Bits(); {
	case bits >= 31:
		return math.MaxInt32
	case bits <= 1:
		return 1 << bits
	default:
		return 1<<bits - 2
	}
}

// DiscoverClients ARP-scans the interface's IPv4 subnet and returns the hosts
// that respond, excluding this host and the gateway. These are the devices the
// appliance can manage when you ask it to steer the whole LAN. Hosts already
// steered answer too: the scan asks them directly.
//
// It sends a request to every address, scanGap apart, and collects the
// replies until wait after the last one (0 => 200ms). A subnet larger than
// MaxScanHosts returns a *TooLargeError.
func DiscoverClients(iface string, gateway netip.Addr, wait time.Duration) ([]Target, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", iface, err)
	}
	prefix, self, err := ifaceIPv4Prefix(ifi)
	if err != nil {
		return nil, err
	}
	if n := hostCount(prefix); n > MaxScanHosts {
		return nil, &TooLargeError{Prefix: prefix, Hosts: n}
	}
	c, err := arp.Dial(ifi)
	if err != nil {
		return nil, fmt.Errorf("arp dial: %w", err)
	}
	defer c.Close()
	return scan(c, prefix, self, gateway, wait, time.Sleep), nil
}

// arpConn is the part of *arp.Client a scan uses.
type arpConn interface {
	Request(ip netip.Addr) error
	Read() (*arp.Packet, *ethernet.Frame, error)
	SetReadDeadline(t time.Time) error
}

// scan asks every host address of prefix but self and gateway, and returns
// those that answered, in address order. sleep paces the requests.
func scan(c arpConn, prefix netip.Prefix, self, gateway netip.Addr, wait time.Duration, sleep func(time.Duration)) []Target {
	if wait == 0 {
		wait = 200 * time.Millisecond
	}
	asked := map[netip.Addr]bool{}
	var mu sync.Mutex
	found := map[netip.Addr]net.HardwareAddr{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			p, _, err := c.Read()
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) {
					return
				}
				continue // e.g. a malformed packet
			}
			if p.Operation != arp.OperationReply {
				continue
			}
			mu.Lock()
			if asked[p.SenderIP] {
				found[p.SenderIP] = slices.Clone(p.SenderHardwareAddr)
			}
			mu.Unlock()
		}
	}()
	for ip := prefix.Masked().Addr().Next(); prefix.Contains(ip); ip = ip.Next() {
		if ip == self || ip == gateway || !isUnicastHost(ip, prefix) {
			continue
		}
		mu.Lock()
		asked[ip] = true
		mu.Unlock()
		_ = c.Request(ip)
		sleep(scanGap)
	}
	sleep(wait)
	c.SetReadDeadline(time.Now())
	<-done

	out := make([]Target, 0, len(found))
	for ip, mac := range found {
		out = append(out, Target{IP: ip, MAC: mac})
	}
	slices.SortFunc(out, func(a, b Target) int { return a.IP.Compare(b.IP) })
	return out
}

// ifaceIPv4Prefix returns the first IPv4 prefix and address on the interface.
func ifaceIPv4Prefix(ifi *net.Interface) (netip.Prefix, netip.Addr, error) {
	addrs, err := ifi.Addrs()
	if err != nil {
		return netip.Prefix{}, netip.Addr{}, err
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := ipn.IP.To4()
		if ip4 == nil {
			continue
		}
		ones, _ := ipn.Mask.Size()
		addr, ok := netip.AddrFromSlice(ip4)
		if !ok {
			continue
		}
		return netip.PrefixFrom(addr, ones), addr, nil
	}
	return netip.Prefix{}, netip.Addr{}, fmt.Errorf("no IPv4 address on %s", ifi.Name)
}

// isUnicastHost excludes the network and broadcast addresses of the prefix.
func isUnicastHost(ip netip.Addr, p netip.Prefix) bool {
	if ip == p.Masked().Addr() {
		return false // network address
	}
	// Broadcast = all host bits set.
	b := ip.As4()
	bits := p.Bits()
	hostBits := 32 - bits
	if hostBits <= 0 {
		return true
	}
	v := binary.BigEndian.Uint32(b[:])
	mask := uint32((1 << hostBits) - 1)
	return v&mask != mask
}
