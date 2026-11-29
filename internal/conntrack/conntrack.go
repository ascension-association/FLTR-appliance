// Package conntrack reads the kernel's connection tracking table over
// netlink (ctnetlink), with each connection's byte counters, for FLTR's
// bandwidth metrics. It needs conntrack accounting, which firewall.Setup
// turns on.
package conntrack

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/mdlayher/netlink"
)

// Conn is a tracked connection, oriented as it started (client -> server),
// with the bytes moved each way so far.
type Conn struct {
	ID             uint32
	Proto          uint8
	Client, Server netip.AddrPort
	BytesOut       uint64 // client -> server
	BytesIn        uint64 // server -> client
}

const (
	familyNetfilter = 12 // NETLINK_NETFILTER
	// (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET
	msgGet = 1<<8 | 1

	ctaTupleOrig     = 1
	ctaCountersOrig  = 9
	ctaCountersReply = 10
	ctaID            = 12

	ctaTupleIP    = 1
	ctaTupleProto = 2
	ctaIPv4Src    = 1
	ctaIPv4Dst    = 2
	ctaIPv6Src    = 3
	ctaIPv6Dst    = 4
	ctaProtoNum   = 1
	ctaProtoSrc   = 2
	ctaProtoDst   = 3

	ctaCountersBytes = 2
)

// Dump returns every tracked connection, IPv4 and IPv6.
func Dump() ([]Conn, error) {
	c, err := netlink.Dial(familyNetfilter, nil)
	if err != nil {
		return nil, fmt.Errorf("conntrack: %w", err)
	}
	defer c.Close()
	// nfgenmsg: family AF_UNSPEC (all), version NFNETLINK_V0, res_id 0.
	msgs, err := c.Execute(netlink.Message{
		Header: netlink.Header{Type: msgGet, Flags: netlink.Request | netlink.Dump},
		Data:   []byte{0, 0, 0, 0},
	})
	if err != nil {
		return nil, fmt.Errorf("conntrack: dump: %w", err)
	}
	conns := make([]Conn, 0, len(msgs))
	for _, m := range msgs {
		if conn, ok := Parse(m.Data); ok {
			conns = append(conns, conn)
		}
	}
	return conns, nil
}

// Parse decodes one ctnetlink message (nfgenmsg header and attributes). It
// reports false for a message it can't use.
func Parse(b []byte) (Conn, bool) {
	var c Conn
	if len(b) < 4 {
		return c, false
	}
	ad, err := netlink.NewAttributeDecoder(b[4:])
	if err != nil {
		return c, false
	}
	ad.ByteOrder = binary.BigEndian
	ok := false
	for ad.Next() {
		switch ad.Type() {
		case ctaTupleOrig:
			ad.Nested(func(nd *netlink.AttributeDecoder) error {
				ok = parseTuple(nd, &c)
				return nil
			})
		case ctaCountersOrig:
			ad.Nested(func(nd *netlink.AttributeDecoder) error {
				c.BytesOut = counterBytes(nd)
				return nil
			})
		case ctaCountersReply:
			ad.Nested(func(nd *netlink.AttributeDecoder) error {
				c.BytesIn = counterBytes(nd)
				return nil
			})
		case ctaID:
			c.ID = ad.Uint32()
		}
	}
	return c, ok && ad.Err() == nil
}

func parseTuple(ad *netlink.AttributeDecoder, c *Conn) bool {
	var src, dst netip.Addr
	var sport, dport uint16
	for ad.Next() {
		switch ad.Type() {
		case ctaTupleIP:
			ad.Nested(func(nd *netlink.AttributeDecoder) error {
				for nd.Next() {
					a, _ := netip.AddrFromSlice(nd.Bytes())
					switch nd.Type() {
					case ctaIPv4Src, ctaIPv6Src:
						src = a
					case ctaIPv4Dst, ctaIPv6Dst:
						dst = a
					}
				}
				return nil
			})
		case ctaTupleProto:
			ad.Nested(func(nd *netlink.AttributeDecoder) error {
				nd.ByteOrder = binary.BigEndian
				for nd.Next() {
					switch nd.Type() {
					case ctaProtoNum:
						c.Proto = nd.Uint8()
					case ctaProtoSrc:
						sport = nd.Uint16()
					case ctaProtoDst:
						dport = nd.Uint16()
					}
				}
				return nil
			})
		}
	}
	if !src.IsValid() || !dst.IsValid() {
		return false
	}
	c.Client, c.Server = netip.AddrPortFrom(src.Unmap(), sport), netip.AddrPortFrom(dst.Unmap(), dport)
	return true
}

func counterBytes(ad *netlink.AttributeDecoder) uint64 {
	ad.ByteOrder = binary.BigEndian
	var n uint64
	for ad.Next() {
		if ad.Type() == ctaCountersBytes {
			n = ad.Uint64()
		}
	}
	return n
}
