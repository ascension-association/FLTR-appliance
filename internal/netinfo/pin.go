package netinfo

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"

	"github.com/mdlayher/netlink"
)

const (
	rtmDelNeigh  = 29
	afInet       = 2
	nudPermanent = 0x80
	ndaLLAddrLen = 6
)

// PinNeighbor fixes the kernel's IPv4 neighbor entry for ip on iface at
// mac (NUD_PERMANENT), so ARP replies from other devices no longer move
// it, like `ip neigh replace ip lladdr mac nud permanent dev iface`.
func PinNeighbor(iface string, ip netip.Addr, mac net.HardwareAddr) error {
	if len(mac) != ndaLLAddrLen {
		return fmt.Errorf("pin %s: bad MAC %s", ip, mac)
	}
	return neighRequest(rtmNewNeigh, netlink.Create|netlink.Replace, iface, ip, mac, nudPermanent)
}

// UnpinNeighbor removes the neighbor entry for ip on iface, which the
// kernel then learns again by ARP, like `ip neigh del ip dev iface`.
func UnpinNeighbor(iface string, ip netip.Addr) error {
	return neighRequest(rtmDelNeigh, 0, iface, ip, nil, 0)
}

func neighRequest(typ netlink.HeaderType, flags netlink.HeaderFlags, iface string, ip netip.Addr, mac net.HardwareAddr, state uint16) error {
	ip = ip.Unmap()
	if !ip.Is4() {
		return fmt.Errorf("neighbor %s: not IPv4", ip)
	}
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	data, err := neighMsg(int32(ifi.Index), ip, mac, state)
	if err != nil {
		return err
	}
	c, err := netlink.Dial(familyRoute, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Execute(netlink.Message{
		Header: netlink.Header{Type: typ, Flags: netlink.Request | netlink.Acknowledge | flags},
		Data:   data,
	})
	if err != nil {
		return fmt.Errorf("neighbor %s on %s: %w", ip, iface, err)
	}
	return nil
}

// neighMsg builds an ndmsg for ip on ifindex, and its attributes.
func neighMsg(ifindex int32, ip netip.Addr, mac net.HardwareAddr, state uint16) ([]byte, error) {
	hdr := make([]byte, ndmsgLen)
	hdr[0] = afInet
	binary.NativeEndian.PutUint32(hdr[4:8], uint32(ifindex))
	binary.NativeEndian.PutUint16(hdr[8:10], state)
	ae := netlink.NewAttributeEncoder()
	a4 := ip.As4()
	ae.Bytes(ndaDst, a4[:])
	if mac != nil {
		ae.Bytes(ndaLLAddr, mac)
	}
	attrs, err := ae.Encode()
	if err != nil {
		return nil, err
	}
	return append(hdr, attrs...), nil
}
