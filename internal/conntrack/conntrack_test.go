package conntrack

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/mdlayher/netlink"
)

// A message as the kernel sends it: nested attributes, big-endian numbers.
func TestParse(t *testing.T) {
	ae := netlink.NewAttributeEncoder()
	ae.ByteOrder = binary.BigEndian
	ae.Nested(ctaTupleOrig, func(t *netlink.AttributeEncoder) error {
		t.Nested(ctaTupleIP, func(ip *netlink.AttributeEncoder) error {
			ip.Bytes(ctaIPv4Src, []byte{192, 168, 1, 10})
			ip.Bytes(ctaIPv4Dst, []byte{142, 250, 1, 1})
			return nil
		})
		t.Nested(ctaTupleProto, func(p *netlink.AttributeEncoder) error {
			p.ByteOrder = binary.BigEndian
			p.Uint8(ctaProtoNum, 6)
			p.Uint16(ctaProtoSrc, 50123)
			p.Uint16(ctaProtoDst, 443)
			return nil
		})
		return nil
	})
	ae.Nested(ctaCountersOrig, func(c *netlink.AttributeEncoder) error {
		c.ByteOrder = binary.BigEndian
		c.Uint64(1, 10)
		c.Uint64(ctaCountersBytes, 1500)
		return nil
	})
	ae.Nested(ctaCountersReply, func(c *netlink.AttributeEncoder) error {
		c.ByteOrder = binary.BigEndian
		c.Uint64(ctaCountersBytes, 2_000_000)
		return nil
	})
	ae.Uint32(ctaID, 77)
	b, err := ae.Encode()
	if err != nil {
		t.Fatal(err)
	}
	c, ok := Parse(append([]byte{2, 0, 0, 0}, b...))
	want := Conn{
		ID: 77, Proto: 6,
		Client:   netip.MustParseAddrPort("192.168.1.10:50123"),
		Server:   netip.MustParseAddrPort("142.250.1.1:443"),
		BytesOut: 1500, BytesIn: 2_000_000,
	}
	if !ok || c != want {
		t.Errorf("Parse = %+v, %v; want %+v", c, ok, want)
	}
	if _, ok := Parse([]byte{2, 0}); ok {
		t.Error("parsed a short message")
	}
}
