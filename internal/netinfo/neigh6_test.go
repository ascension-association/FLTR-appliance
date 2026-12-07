package netinfo

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	"github.com/mdlayher/netlink"
)

func TestParseNeigh6(t *testing.T) {
	msg := func(ip string, mac net.HardwareAddr, state uint16) netlink.Message {
		hdr := make([]byte, ndmsgLen)
		hdr[0] = afInet6
		binary.NativeEndian.PutUint32(hdr[4:8], 3)
		binary.NativeEndian.PutUint16(hdr[8:10], state)
		ae := netlink.NewAttributeEncoder()
		ae.Bytes(ndaDst, netip.MustParseAddr(ip).AsSlice())
		if mac != nil {
			ae.Bytes(ndaLLAddr, mac)
		}
		b, _ := ae.Encode()
		return netlink.Message{Header: netlink.Header{Type: rtmNewNeigh}, Data: append(hdr, b...)}
	}
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 0x10}
	got := parseNeigh6([]netlink.Message{
		msg("2001:db8:1::10", mac, 0x02),      // reachable
		msg("2001:db8:1::11", mac, nudFailed), // failed: no address
		msg("2001:db8:1::12", nil, 0x04),      // stale, but no address
		msg("2001:db8:1::13", mac, nudIncomplet),
	})
	if len(got) != 1 || got[neigh6Key{netip.MustParseAddr("2001:db8:1::10"), 3}].String() != mac.String() {
		t.Errorf("parseNeigh6 = %v", got)
	}
}

func TestNeighMsg(t *testing.T) {
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	b, err := neighMsg(7, netip.MustParseAddr("192.168.1.1"), mac, nudPermanent)
	if err != nil {
		t.Fatal(err)
	}
	if b[0] != afInet || binary.NativeEndian.Uint32(b[4:8]) != 7 || binary.NativeEndian.Uint16(b[8:10]) != nudPermanent {
		t.Errorf("ndmsg header % x", b[:ndmsgLen])
	}
	ad, err := netlink.NewAttributeDecoder(b[ndmsgLen:])
	if err != nil {
		t.Fatal(err)
	}
	var dst, ll []byte
	for ad.Next() {
		switch ad.Type() {
		case ndaDst:
			dst = ad.Bytes()
		case ndaLLAddr:
			ll = ad.Bytes()
		}
	}
	if net.IP(dst).String() != "192.168.1.1" || net.HardwareAddr(ll).String() != mac.String() {
		t.Errorf("attributes dst %v lladdr %v", dst, ll)
	}
	// Unpinning names only the address.
	b, _ = neighMsg(7, netip.MustParseAddr("192.168.1.1"), nil, 0)
	if len(b) != ndmsgLen+8 {
		t.Errorf("delete message is %d bytes, want the header and the address", len(b))
	}
	if err := PinNeighbor("lo", netip.MustParseAddr("2001:db8::1"), mac); err == nil {
		t.Error("IPv6 pin accepted")
	}
}
