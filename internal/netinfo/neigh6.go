package netinfo

import (
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/mdlayher/netlink"
)

// IPv6 neighbors aren't in /proc/net/arp: they're read from the kernel's
// neighbor table over rtnetlink (RTM_GETNEIGH). The appliance has an entry for
// each device whose IPv6 it forwards replies to, which with IPv6 steered
// or bridged is every device using IPv6 through it.

const (
	familyRoute  = 0 // NETLINK_ROUTE
	rtmNewNeigh  = 28
	rtmGetNeigh  = 30
	afInet6      = 10
	ndaDst       = 1
	ndaLLAddr    = 2
	ndmsgLen     = 12
	nudIncomplet = 0x01
	nudFailed    = 0x20
	nudNoARP     = 0x40
)

// neigh6Cache keeps one dump of the table for a few seconds: callers look
// up many addresses at once (every connection's client, each minute).
var neigh6Cache struct {
	sync.Mutex
	at      time.Time
	entries map[neigh6Key]net.HardwareAddr
}

type neigh6Key struct {
	ip      netip.Addr
	ifindex int32
}

const (
	neigh6TTL  = 5 * time.Second
	neigh6Miss = time.Second // the soonest a miss dumps the table again
)

// neighbor6MAC returns the MAC address of the IPv6 neighbor ip, on iface
// unless iface is "", or nil if the kernel has none for it.
func neighbor6MAC(ip netip.Addr, iface string) net.HardwareAddr {
	var ifindex int32
	if iface != "" {
		ifi, err := net.InterfaceByName(iface)
		if err != nil {
			return nil
		}
		ifindex = int32(ifi.Index)
	}
	neigh6Cache.Lock()
	defer neigh6Cache.Unlock()
	if neigh6Cache.entries == nil || time.Since(neigh6Cache.at) > neigh6TTL {
		entries, err := dumpNeigh6()
		if err != nil {
			return nil
		}
		neigh6Cache.entries, neigh6Cache.at = entries, time.Now()
	}
	ip = ip.WithZone("")
	if mac := neigh6Find(ip, ifindex); mac != nil {
		return mac
	}
	// Not there: a device's new address may have come since the dump, so
	// look again, at most once a second.
	if time.Since(neigh6Cache.at) < neigh6Miss {
		return nil
	}
	entries, err := dumpNeigh6()
	if err != nil {
		return nil
	}
	neigh6Cache.entries, neigh6Cache.at = entries, time.Now()
	return neigh6Find(ip, ifindex)
}

// neigh6Find looks ip up in the dump. neigh6Cache is held.
func neigh6Find(ip netip.Addr, ifindex int32) net.HardwareAddr {
	for k, mac := range neigh6Cache.entries {
		if k.ip == ip && (ifindex == 0 || k.ifindex == ifindex) {
			return mac
		}
	}
	return nil
}

// Neighbor6 is an entry of the kernel's IPv6 neighbor table.
type Neighbor6 struct {
	IP  netip.Addr
	MAC net.HardwareAddr
}

// Neighbors6 returns the kernel's IPv6 neighbors on iface that have a
// usable link-layer address.
func Neighbors6(iface string) ([]Neighbor6, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	entries, err := dumpNeigh6()
	if err != nil {
		return nil, err
	}
	var out []Neighbor6
	for k, mac := range entries {
		if k.ifindex == int32(ifi.Index) {
			out = append(out, Neighbor6{IP: k.ip, MAC: mac})
		}
	}
	return out, nil
}

// dumpNeigh6 reads the kernel's IPv6 neighbor table: the entries with a
// usable link-layer address.
func dumpNeigh6() (map[neigh6Key]net.HardwareAddr, error) {
	c, err := netlink.Dial(familyRoute, nil)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	req := make([]byte, ndmsgLen)
	req[0] = afInet6
	msgs, err := c.Execute(netlink.Message{
		Header: netlink.Header{Type: rtmGetNeigh, Flags: netlink.Request | netlink.Dump},
		Data:   req,
	})
	if err != nil {
		return nil, err
	}
	return parseNeigh6(msgs), nil
}

// parseNeigh6 decodes RTM_NEWNEIGH messages.
func parseNeigh6(msgs []netlink.Message) map[neigh6Key]net.HardwareAddr {
	out := map[neigh6Key]net.HardwareAddr{}
	for _, m := range msgs {
		if m.Header.Type != rtmNewNeigh || len(m.Data) < ndmsgLen || m.Data[0] != afInet6 {
			continue
		}
		ifindex := int32(binary.NativeEndian.Uint32(m.Data[4:8]))
		state := binary.NativeEndian.Uint16(m.Data[8:10])
		if state&(nudIncomplet|nudFailed|nudNoARP) != 0 {
			continue
		}
		ad, err := netlink.NewAttributeDecoder(m.Data[ndmsgLen:])
		if err != nil {
			continue
		}
		var ip netip.Addr
		var mac net.HardwareAddr
		for ad.Next() {
			switch ad.Type() {
			case ndaDst:
				ip, _ = netip.AddrFromSlice(ad.Bytes())
			case ndaLLAddr:
				if b := ad.Bytes(); len(b) == 6 {
					mac = net.HardwareAddr(append([]byte(nil), b...))
				}
			}
		}
		if ip.IsValid() && mac != nil {
			out[neigh6Key{ip, ifindex}] = mac
		}
	}
	return out
}

// AllNeighbors returns the kernel's IPv4 (Neighbors) and IPv6 neighbors
// with a usable link-layer address, on every interface: a device's
// current addresses of both kinds.
func AllNeighbors() map[netip.Addr]net.HardwareAddr {
	out := Neighbors()
	entries, err := dumpNeigh6()
	if err != nil {
		return out
	}
	for k, mac := range entries {
		out[k.ip.WithZone("")] = mac
	}
	return out
}
