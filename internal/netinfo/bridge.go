package netinfo

import (
	"bufio"
	"bytes"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// sysfs and procfs are where interface state is read from; tests point them
// elsewhere.
var (
	sysfs  = "/sys"
	procfs = "/proc"
)

// Bridge describes this host's uplink when it is a Linux bridge.
type Bridge struct {
	Name   string   // the bridge interface, e.g. br0
	Ports  []string // its member interfaces, sorted
	Linked []string // the ports that have a carrier (a cable plugged in)
}

// UplinkBridge returns the bridge that carries this host's IPv4 default
// route, with that route's gateway, or false if the uplink isn't a bridge.
// The bridge is returned whatever number of its ports are linked: with one,
// it works like a single interface.
func UplinkBridge() (Bridge, netip.Addr, bool) {
	for _, r := range DefaultRoutes() {
		if !r.Gateway.Is4() {
			continue
		}
		if b, ok := bridgeOf(r.Iface); ok {
			return b, r.Gateway, true
		}
	}
	return Bridge{}, netip.Addr{}, false
}

// bridgeOf returns iface's ports if it is a bridge.
func bridgeOf(iface string) (Bridge, bool) {
	dir := filepath.Join(sysfs, "class", "net", iface)
	if _, err := os.Stat(filepath.Join(dir, "bridge")); err != nil {
		return Bridge{}, false
	}
	b := Bridge{Name: iface}
	ents, _ := os.ReadDir(filepath.Join(dir, "brif"))
	for _, e := range ents {
		b.Ports = append(b.Ports, e.Name())
	}
	slices.Sort(b.Ports)
	for _, p := range b.Ports {
		c, err := os.ReadFile(filepath.Join(sysfs, "class", "net", p, "carrier"))
		if err == nil && strings.TrimSpace(string(c)) == "1" {
			b.Linked = append(b.Linked, p)
		}
	}
	return b, true
}

// Learned is a device a bridge has learned on one of its ports: frames from
// MAC came in through Port.
type Learned struct {
	MAC  net.HardwareAddr
	Port string
}

// fdbEntrySize is the size of struct __fdb_entry (<linux/if_bridge.h>), the
// records of /sys/class/net/<bridge>/brforward:
//
//	mac_addr[6] port_no is_local ageing_timer_value(4) port_hi pad0 unused(2)
const fdbEntrySize = 16

// Learned returns the devices the bridge has learned from its forwarding
// database, leaving out this host's own addresses. Entries age out of it
// after about five minutes without frames from the device.
func (b Bridge) Learned() ([]Learned, error) {
	ports := map[int]string{}
	for _, p := range b.Ports {
		v, err := os.ReadFile(filepath.Join(sysfs, "class", "net", p, "brport", "port_no"))
		if err != nil {
			continue
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(string(v)), 0, 32); err == nil {
			ports[int(n)] = p
		}
	}
	raw, err := os.ReadFile(filepath.Join(sysfs, "class", "net", b.Name, "brforward"))
	if err != nil {
		return nil, err
	}
	return parseFDB(raw, ports), nil
}

// parseFDB decodes brforward records, naming their ports from ports (by
// port number). It skips local entries, group addresses, entries on ports
// it can't name, and repeats (the same device on several VLANs).
func parseFDB(raw []byte, ports map[int]string) []Learned {
	var out []Learned
	seen := map[string]bool{}
	for ; len(raw) >= fdbEntrySize; raw = raw[fdbEntrySize:] {
		mac := net.HardwareAddr(slices.Clone(raw[:6]))
		local := raw[7] != 0
		port, ok := ports[int(raw[12])<<8|int(raw[6])]
		if local || !ok || mac[0]&1 != 0 {
			continue
		}
		key := mac.String() + "@" + port
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, Learned{MAC: mac, Port: port})
	}
	return out
}

// Neighbors returns the kernel's IPv4 neighbors (ARP table) that have a MAC
// address, by IP address.
func Neighbors() map[netip.Addr]net.HardwareAddr {
	out := map[netip.Addr]net.HardwareAddr{}
	f, err := os.Open(filepath.Join(procfs, "net", "arp"))
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 || fields[2] == "0x0" {
			continue
		}
		ip, err := netip.ParseAddr(fields[0])
		hw, herr := net.ParseMAC(fields[3])
		if err == nil && herr == nil {
			out[ip] = hw
		}
	}
	return out
}

// IPv4ForMAC returns the IPv4 address the kernel's ARP table has for mac,
// or an invalid address if it has none or more than one (a router or a
// device that changed address, where any one could be wrong).
func IPv4ForMAC(mac net.HardwareAddr) netip.Addr {
	if len(mac) == 0 {
		return netip.Addr{}
	}
	var found netip.Addr
	for ip, hw := range Neighbors() {
		if !bytes.Equal(hw, mac) || !ip.Is4() {
			continue
		}
		if found.IsValid() {
			return netip.Addr{}
		}
		found = ip
	}
	return found
}

// NeighborMAC returns the MAC address of the neighbor ip from the kernel's
// ARP table (IPv4) or neighbor table (IPv6), on iface unless iface is "",
// or nil if it has none.
func NeighborMAC(ip netip.Addr, iface string) net.HardwareAddr {
	ip = ip.Unmap()
	if ip.Is6() {
		return neighbor6MAC(ip, iface)
	}
	if !ip.Is4() {
		return nil
	}
	f, err := os.Open(filepath.Join(procfs, "net", "arp"))
	if err != nil {
		return nil
	}
	defer f.Close()
	want := ip.String()
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		// IP address  HW type  Flags  HW address  Mask  Device
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 || fields[0] != want || fields[2] == "0x0" || (iface != "" && fields[5] != iface) {
			continue
		}
		if hw, err := net.ParseMAC(fields[3]); err == nil {
			return hw
		}
	}
	return nil
}
