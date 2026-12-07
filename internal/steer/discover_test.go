package steer

import (
	"errors"
	"math"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/mdlayher/arp"
	"github.com/mdlayher/ethernet"
)

// fakeARP answers requests for the addresses in hosts, like the devices on a
// network would.
type fakeARP struct {
	hosts map[netip.Addr]net.HardwareAddr

	mu      sync.Mutex
	asked   []netip.Addr
	replies chan *arp.Packet
	closed  chan struct{}
	once    sync.Once
}

func newFakeARP(hosts map[netip.Addr]net.HardwareAddr) *fakeARP {
	return &fakeARP{hosts: hosts, replies: make(chan *arp.Packet, 4096), closed: make(chan struct{})}
}

func (f *fakeARP) Request(ip netip.Addr) error {
	f.mu.Lock()
	f.asked = append(f.asked, ip)
	f.mu.Unlock()
	if mac, ok := f.hosts[ip]; ok {
		p, err := arp.NewPacket(arp.OperationReply, mac, ip, mustMAC("02:00:00:00:00:fe"), netip.MustParseAddr("192.168.1.2"))
		if err != nil {
			return err
		}
		f.replies <- p
	}
	return nil
}

func (f *fakeARP) Read() (*arp.Packet, *ethernet.Frame, error) {
	// Replies already in arrived before the deadline: the fake scan
	// doesn't really wait.
	select {
	case p := <-f.replies:
		return p, nil, nil
	default:
	}
	select {
	case p := <-f.replies:
		return p, nil, nil
	case <-f.closed:
		return nil, nil, os.ErrDeadlineExceeded
	}
}

func (f *fakeARP) SetReadDeadline(time.Time) error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

func TestScan(t *testing.T) {
	prefix := netip.MustParsePrefix("192.168.1.0/24")
	self, gw := netip.MustParseAddr("192.168.1.2"), netip.MustParseAddr("192.168.1.1")
	f := newFakeARP(map[netip.Addr]net.HardwareAddr{
		netip.MustParseAddr("192.168.1.50"): mustMAC("02:00:00:00:00:50"),
		netip.MustParseAddr("192.168.1.10"): mustMAC("02:00:00:00:00:10"),
		gw:                                  mustMAC("02:00:00:00:00:01"),
	})
	var slept time.Duration
	got := scan(f, prefix, self, gw, 0, func(d time.Duration) { slept += d })

	if len(got) != 2 || got[0].IP != netip.MustParseAddr("192.168.1.10") || got[1].IP != netip.MustParseAddr("192.168.1.50") ||
		got[1].MAC.String() != "02:00:00:00:00:50" {
		t.Errorf("scan found %v, want .10 and .50 in order", got)
	}
	// Every host but this one and the gateway is asked, once.
	if len(f.asked) != 252 {
		t.Errorf("asked %d addresses, want 252", len(f.asked))
	}
	for _, ip := range f.asked {
		if ip == self || ip == gw {
			t.Errorf("asked %s", ip)
		}
	}
	// Paced, then a wait for late answers: not 200ms per address.
	if want := 252*scanGap + 200*time.Millisecond; slept != want {
		t.Errorf("slept %s, want %s", slept, want)
	}
}

func TestHostCount(t *testing.T) {
	for _, tc := range []struct {
		prefix string
		want   int
	}{
		{"192.168.1.0/24", 254},
		{"10.0.0.0/22", 1022},
		{"10.0.0.0/21", 2046},
		{"10.0.0.0/8", 1<<24 - 2},
		{"10.0.0.0/31", 2},
		{"10.0.0.0/0", math.MaxInt32},
	} {
		if got := hostCount(netip.MustParsePrefix(tc.prefix)); got != tc.want {
			t.Errorf("hostCount(%s) = %d, want %d", tc.prefix, got, tc.want)
		}
	}
	if hostCount(netip.MustParsePrefix("10.0.0.0/22")) > MaxScanHosts || hostCount(netip.MustParsePrefix("10.0.0.0/21")) <= MaxScanHosts {
		t.Error("the scan limit isn't a /22")
	}
	var err error = &TooLargeError{Prefix: netip.MustParsePrefix("10.1.2.3/16"), Hosts: 65534}
	var tl *TooLargeError
	if !errors.As(err, &tl) || err.Error() != "subnet 10.1.0.0/16 has 65534 addresses, more than the 1022 FLTR scans" {
		t.Errorf("error = %q", err)
	}
}
