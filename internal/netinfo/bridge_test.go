package netinfo

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestBridgeOf(t *testing.T) {
	sysfs = t.TempDir()
	t.Cleanup(func() { sysfs = "/sys" })
	mk := func(p, content string) {
		p = filepath.Join(sysfs, "class", "net", p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if content == "" {
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
			return
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk("br0/bridge", "")
	mk("br0/brif/eth1", "")
	mk("br0/brif/eth0", "")
	mk("eth0/carrier", "1\n")
	mk("eth1/carrier", "0\n")
	mk("eth2/carrier", "1\n")

	if _, ok := bridgeOf("eth2"); ok {
		t.Error("eth2 is not a bridge")
	}
	b, ok := bridgeOf("br0")
	if !ok || b.Name != "br0" || !slices.Equal(b.Ports, []string{"eth0", "eth1"}) || !slices.Equal(b.Linked, []string{"eth0"}) {
		t.Errorf("bridgeOf(br0) = %+v, %v; want ports eth0,eth1 with eth0 linked", b, ok)
	}
	mk("eth1/carrier", "1\n")
	if b, _ := bridgeOf("br0"); !slices.Equal(b.Linked, []string{"eth0", "eth1"}) {
		t.Errorf("linked = %v; want eth0,eth1", b.Linked)
	}
}

func fdbRecord(mac string, port int, local bool) []byte {
	m, _ := net.ParseMAC(mac)
	r := make([]byte, fdbEntrySize)
	copy(r, m)
	r[6] = byte(port)
	if local {
		r[7] = 1
	}
	r[12] = byte(port >> 8)
	return r
}

func TestLearned(t *testing.T) {
	sysfs = t.TempDir()
	t.Cleanup(func() { sysfs = "/sys" })
	write := func(p, content string) {
		p = filepath.Join(sysfs, "class", "net", p)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("eth0/brport/port_no", "0x1\n")
	write("eth1/brport/port_no", "0x102\n") // port_hi in use
	var raw []byte
	raw = append(raw, fdbRecord("02:00:00:00:00:01", 1, false)...)     // router, eth0
	raw = append(raw, fdbRecord("02:00:00:00:00:10", 0x102, false)...) // client, eth1
	raw = append(raw, fdbRecord("02:00:00:00:00:10", 0x102, false)...) // same, another VLAN
	raw = append(raw, fdbRecord("02:00:00:00:00:aa", 1, true)...)      // this host
	raw = append(raw, fdbRecord("01:00:5e:00:00:fb", 1, false)...)     // multicast
	raw = append(raw, fdbRecord("02:00:00:00:00:20", 7, false)...)     // unknown port
	raw = append(raw, 0, 1, 2)                                         // partial record
	write("br0/brforward", string(raw))

	got, err := Bridge{Name: "br0", Ports: []string{"eth0", "eth1"}}.Learned()
	if err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, l := range got {
		s = append(s, l.MAC.String()+"@"+l.Port)
	}
	want := []string{"02:00:00:00:00:01@eth0", "02:00:00:00:00:10@eth1"}
	if !slices.Equal(s, want) {
		t.Errorf("Learned = %v, want %v", s, want)
	}
}

func TestNeighborMAC(t *testing.T) {
	procfs = t.TempDir()
	t.Cleanup(func() { procfs = "/proc" })
	os.MkdirAll(filepath.Join(procfs, "net"), 0o755)
	os.WriteFile(filepath.Join(procfs, "net", "arp"), []byte(
		"IP address       HW type     Flags       HW address            Mask     Device\n"+
			"192.168.1.1      0x1         0x2         02:00:00:00:00:01     *        br0\n"+
			"192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        br0\n"+
			"10.0.0.1         0x1         0x2         02:00:00:00:00:02     *        wg0\n"), 0o644)
	ip := netip.MustParseAddr
	if m := NeighborMAC(ip("192.168.1.1"), "br0"); m.String() != "02:00:00:00:00:01" {
		t.Errorf("192.168.1.1 on br0 = %v", m)
	}
	if m := NeighborMAC(ip("192.168.1.1"), ""); m == nil {
		t.Error("192.168.1.1 on any interface: not found")
	}
	if m := NeighborMAC(ip("10.0.0.1"), "br0"); m != nil {
		t.Errorf("10.0.0.1 is on wg0, not br0: got %v", m)
	}
	if m := NeighborMAC(ip("192.168.1.9"), "br0"); m != nil {
		t.Errorf("incomplete entry = %v, want nil", m)
	}
}

func TestIPv4ForMAC(t *testing.T) {
	procfs = t.TempDir()
	t.Cleanup(func() { procfs = "/proc" })
	os.MkdirAll(filepath.Join(procfs, "net"), 0o755)
	os.WriteFile(filepath.Join(procfs, "net", "arp"), []byte(
		"IP address       HW type     Flags       HW address            Mask     Device\n"+
			"192.168.1.10     0x1         0x2         02:00:00:00:00:10     *        eth0\n"+
			"192.168.1.20     0x1         0x2         02:00:00:00:00:20     *        eth0\n"+
			"192.168.1.21     0x1         0x2         02:00:00:00:00:20     *        eth0\n"), 0o644)
	mac := func(s string) net.HardwareAddr { m, _ := net.ParseMAC(s); return m }
	if got := IPv4ForMAC(mac("02:00:00:00:00:10")); got != netip.MustParseAddr("192.168.1.10") {
		t.Errorf("IPv4ForMAC = %v, want 192.168.1.10", got)
	}
	for _, m := range []string{"02:00:00:00:00:20", "02:00:00:00:00:99"} {
		if got := IPv4ForMAC(mac(m)); got.IsValid() {
			t.Errorf("IPv4ForMAC(%s) = %v, want none (two addresses, or unknown)", m, got)
		}
	}
	if IPv4ForMAC(nil).IsValid() {
		t.Error("IPv4ForMAC(nil) found one")
	}
}
