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
