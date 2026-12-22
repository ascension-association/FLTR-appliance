package filter

import (
	"net"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"
)

func TestDeviceLocks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "locks.json")
	if err := WriteDeviceLocks(path, []DeviceLock{{
		MAC:     "68:54:5a:54:01:23",
		Clients: []netip.Addr{netip.MustParseAddr("192.168.1.30")},
		Domains: []string{"Ring.com.", "amazonaws.com"},
	}}); err != nil {
		t.Fatal(err)
	}
	doorbell, _ := net.ParseMAC("68:54:5a:54:01:23")
	phone, _ := net.ParseMAC("aa:bb:cc:00:00:50")
	neighbors := map[netip.Addr]net.HardwareAddr{
		netip.MustParseAddr("fd00::30"):     doorbell, // its IPv6 address, not in the file
		netip.MustParseAddr("192.168.1.50"): phone,
		netip.MustParseAddr("192.168.1.31"): phone, // took over an address the file lists
	}
	l := NewDeviceLocks(path, func(a netip.Addr) net.HardwareAddr { return neighbors[a] })
	for _, c := range []struct {
		client, name   string
		locked, wantOK bool
	}{
		{"192.168.1.30", "fw.ring.com", true, true},
		{"192.168.1.30", "ring.com.", true, true},
		{"192.168.1.30", "s3.us-east-1.amazonaws.com", true, true},
		{"192.168.1.30", "www.tiktok.com", true, false},
		{"192.168.1.30", "notring.com", true, false},
		{"fd00::30", "www.youtube.com", true, false}, // by MAC address, over IPv6
		{"fd00::30", "fw.ring.com", true, true},
		{"192.168.1.50", "www.tiktok.com", false, false}, // not locked
	} {
		locked, ok := l.Check(netip.MustParseAddr(c.client), c.name)
		if locked != c.locked || ok != c.wantOK {
			t.Errorf("Check(%s, %s) = %v, %v; want %v, %v", c.client, c.name, locked, ok, c.locked, c.wantOK)
		}
	}

	// A new IPv6 address the neighbor table doesn't have yet: once it
	// does, the lock holds at once, not after a cached miss expires.
	fresh := netip.MustParseAddr("fd00::31")
	if locked, _ := l.Check(fresh, "www.youtube.com"); locked {
		t.Error("locked an address no device is known at")
	}
	neighbors[fresh] = doorbell
	if locked, ok := l.Check(fresh, "www.youtube.com"); !locked || ok {
		t.Errorf("the doorbell's new address = %v, %v; want locked", locked, ok)
	}

	// An address in the file that now belongs to another device isn't locked.
	if err := WriteDeviceLocks(path, []DeviceLock{{MAC: "68:54:5a:54:01:23", Clients: []netip.Addr{netip.MustParseAddr("192.168.1.31")}, Domains: []string{"ring.com"}}}); err != nil {
		t.Fatal(err)
	}
	l.mtime = l.mtime.Add(-1) // the file may share its mtime with the last write
	l.Reload()
	if locked, _ := l.Check(netip.MustParseAddr("192.168.1.31"), "www.tiktok.com"); locked {
		t.Error("locked a device that took over the locked device's old address")
	}

	// No file: nothing locked.
	none := NewDeviceLocks(filepath.Join(t.TempDir(), "missing.json"), nil)
	if locked, _ := none.Check(netip.MustParseAddr("192.168.1.30"), "x.com"); locked {
		t.Error("locked with no file")
	}
	var nilLocks *DeviceLocks
	if locked, _ := nilLocks.Check(netip.MustParseAddr("192.168.1.30"), "x.com"); locked {
		t.Error("nil DeviceLocks locked")
	}
}

func TestResolverLocks(t *testing.T) {
	s := NewSafeSearch() // no upstreams: a forwarded query fails with SERVFAIL
	var blocks []Block
	s.SetOnBlock(func(b Block) { blocks = append(blocks, b) })
	s.SetLocked(func(c netip.Addr, name string) (bool, bool) {
		if c.String() != "192.168.1.30" {
			return false, false
		}
		return true, name == "ring.com" || name == "fw.ring.com"
	})
	s.SetLocalNames([]string{"my.fltr.us"}, func() netip.Addr { return netip.MustParseAddr("192.168.1.2") })
	ask := func(from, name string) *dns.Msg {
		w := &fakeWriter{remote: &net.UDPAddr{IP: net.ParseIP(from), Port: 5353}}
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		s.handler(w, q)
		return w.msg
	}
	if m := ask("192.168.1.30", "www.TikTok.com."); m.Rcode != dns.RcodeNameError {
		t.Errorf("locked device, other site: rcode %d, want NXDOMAIN", m.Rcode)
	}
	if len(blocks) != 1 || blocks[0].List != SourceSmartHomeLock || blocks[0].Name != "www.tiktok.com" {
		t.Errorf("blocks = %+v", blocks)
	}
	for _, c := range []struct{ from, name string }{
		{"192.168.1.30", "fw.ring.com."}, // its usual site: forwarded
		{"192.168.1.30", "my.fltr.us."},  // FLTR's page
		{"192.168.1.30", "30.1.168.192.in-addr.arpa."},
		{"192.168.1.40", "www.tiktok.com."}, // not locked
	} {
		if m := ask(c.from, c.name); m.Rcode == dns.RcodeNameError {
			t.Errorf("%s from %s: blocked", c.name, c.from)
		}
	}
	if len(blocks) != 1 {
		t.Errorf("more blocks: %+v", blocks)
	}
	if li := DescribeList(SourceSmartHomeLock); li.Name != "Smart home lock" || li.Quiet {
		t.Errorf("DescribeList = %+v", li)
	}
}
