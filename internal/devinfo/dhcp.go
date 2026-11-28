package devinfo

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// DHCP message types (option 53) that a device sends when it joins or
// renews, and that are worth reading.
const (
	dhcpDiscover = 1
	dhcpRequest  = 3
	dhcpInform   = 8
)

var dhcpMagic = []byte{99, 130, 83, 99}

// ParseDHCP reads a client's DHCP message (a BOOTREQUEST over Ethernet),
// or reports false if b isn't one worth recording.
func ParseDHCP(b []byte) (DHCP, bool) {
	const optStart = 240
	if len(b) < optStart || b[0] != 1 || b[1] != 1 || b[2] != 6 || string(b[236:240]) != string(dhcpMagic) {
		return DHCP{}, false
	}
	d := DHCP{MAC: net.HardwareAddr(append([]byte(nil), b[28:34]...))}
	if ci, _ := netip.AddrFromSlice(b[12:16]); ci.IsValid() && !ci.IsUnspecified() {
		d.IP = ci
	}
	msgType := 0
	for o := b[optStart:]; len(o) > 0; {
		code := o[0]
		if code == 0 { // pad
			o = o[1:]
			continue
		}
		if code == 255 || len(o) < 2 || len(o) < 2+int(o[1]) {
			break
		}
		v := o[2 : 2+int(o[1])]
		o = o[2+int(o[1]):]
		switch code {
		case 12:
			d.Hostname = string(v)
		case 50:
			if len(v) == 4 && !d.IP.IsValid() {
				d.IP = netip.AddrFrom4([4]byte(v))
			}
		case 53:
			if len(v) == 1 {
				msgType = int(v[0])
			}
		case 55:
			d.Params = append([]byte(nil), v...)
		case 60:
			d.VendorClass = string(v)
		}
	}
	switch msgType {
	case dhcpDiscover, dhcpRequest, dhcpInform:
	default:
		return DHCP{}, false
	}
	if binary.BigEndian.Uint16(b[28:30]) == 0 && binary.BigEndian.Uint32(b[30:34]) == 0 {
		return DHCP{}, false // no hardware address
	}
	return d, true
}

// ListenDHCP records the DHCP requests devices broadcast (to port 67) until
// ctx ends. It never answers them: the home network's router stays its
// DHCP server.
func (s *Store) ListenDHCP(ctx context.Context) error {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			// Share the port with a DHCP server on this host, if any
			// (broadcasts reach every socket bound to it). Not
			// SO_REUSEPORT: that would split unicast requests between us.
			serr = errors.Join(
				unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1),
				unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1))
		})
		return errors.Join(err, serr)
	}}
	pc, err := lc.ListenPacket(ctx, "udp4", ":67")
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		pc.Close()
	}()
	buf := make([]byte, 1500)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if d, ok := ParseDHCP(buf[:n]); ok {
			s.AddDHCP(d)
		}
	}
}
