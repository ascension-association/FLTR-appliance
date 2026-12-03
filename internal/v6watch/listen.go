package v6watch

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/mdlayher/packet"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

const etherTypeIPv6 = 0x86dd

// recheck is how often Run checks which interface to listen on.
var recheck = 15 * time.Second

// icmpv6Only passes Ethernet frames whose IPv6 header is followed directly
// by ICMPv6 (next header 58), so no other IPv6 reaches the socket.
var icmpv6Only = func() []bpf.RawInstruction {
	raw, err := bpf.Assemble([]bpf.Instruction{
		bpf.LoadAbsolute{Off: 14 + 6, Size: 1},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 58, SkipFalse: 1},
		bpf.RetConstant{Val: 0xffff},
		bpf.RetConstant{Val: 0},
	})
	if err != nil {
		panic(err)
	}
	return raw
}()

// Run listens on the interface iface names (or waits while it names none),
// moving when it changes, and hands what it hears to w until ctx ends.
// IPv6 may be off on the interface: it reads raw frames, and takes in all
// multicast on the socket, without the interface joining any group.
func (w *Watch) Run(ctx context.Context, iface func() string, logf func(string, ...any)) {
	for ctx.Err() == nil {
		name := iface()
		ifi, err := net.InterfaceByName(name)
		if name != "" && err == nil {
			if err := w.listen(ctx, ifi, iface); err != nil && ctx.Err() == nil && logf != nil {
				logf("v6watch: %s: %v", name, err)
			}
		}
		t := time.NewTimer(recheck)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// listen reads frames on ifi until ctx ends or iface names another interface.
func (w *Watch) listen(ctx context.Context, ifi *net.Interface, iface func() string) error {
	c, err := packet.Listen(ifi, packet.Raw, etherTypeIPv6, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.SetBPF(icmpv6Only); err != nil {
		return fmt.Errorf("filter: %w", err)
	}
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = unix.SetsockoptPacketMreq(int(fd), unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP,
			&unix.PacketMreq{Ifindex: int32(ifi.Index), Type: unix.PACKET_MR_ALLMULTI})
	}); err != nil || serr != nil {
		return fmt.Errorf("all multicast: %w", errors.Join(err, serr))
	}
	buf := make([]byte, 1514)
	for ctx.Err() == nil {
		// Wake up now and then to notice a new interface or the end.
		_ = c.SetReadDeadline(time.Now().Add(recheck))
		n, _, err := c.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if iface() != ifi.Name {
					return nil
				}
				continue
			}
			return err
		}
		w.Handle(buf[:n])
	}
	return nil
}
