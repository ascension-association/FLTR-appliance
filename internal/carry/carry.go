// Package carry passes connections that arrive as IP packets on a TUN device
// on to the internet, as ordinary connections of this program. The Android
// apps' VPN carries lookups only and lets everything else go around it, but
// WhatsApp sends its calls from the VPN's own address, and an answer to that
// address only finds its way back if the call went through the VPN.
//
// It carries TCP and UDP over IPv4, to the networks it's told to and no
// others.
package carry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	nic = 1
	// queued is how many packets may wait to be written to the TUN device.
	queued = 512
	// maxTCPBuffer bounds what one connection holds each way: a phone app has
	// little memory to spare.
	maxTCPBuffer = 512 << 10
	// maxConnecting is how many TCP connections may be opening at once.
	maxConnecting = 128
	// maxUDP is how many UDP flows are carried at once; more are dropped.
	maxUDP = 512
	// udpIdle ends a UDP flow with nothing sent or received. A call sends
	// all the time.
	udpIdle = 2 * time.Minute

	dialTimeout = 15 * time.Second
)

// Carrier carries the connections of one TUN device. Make one with New.
type Carrier struct {
	client netip.Addr
	to     []netip.Prefix
	dial   func(ctx context.Context, network, addr string) (net.Conn, error)

	ctx  context.Context
	end  context.CancelFunc
	st   *stack.Stack
	link *channel.Endpoint
	udps atomic.Int64
	wg   sync.WaitGroup
}

// New returns a Carrier for connections from client, the TUN device's own
// IPv4 address, to the networks to, writing its packets to tun. dial makes
// the outside connections; nil makes ordinary ones. Close ends it.
func New(tun io.Writer, mtu int, client netip.Addr, to []netip.Prefix, dial func(ctx context.Context, network, addr string) (net.Conn, error)) (*Carrier, error) {
	if dial == nil {
		// No keepalives: the app at the other end sends its own, and more
		// would wake a phone's radio every few seconds.
		dial = (&net.Dialer{Timeout: dialTimeout, KeepAlive: -1}).DialContext
	}
	if mtu <= 0 {
		mtu = 1500
	}
	c := &Carrier{client: client, to: to, dial: dial}
	c.ctx, c.end = context.WithCancel(context.Background())
	c.st = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	sack := tcpip.TCPSACKEnabled(true)
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 128 << 10, Max: maxTCPBuffer}
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 128 << 10, Max: maxTCPBuffer}
	for _, o := range []tcpip.SettableTransportProtocolOption{&sack, &rcv, &snd} {
		if err := c.st.SetTransportProtocolOption(tcp.ProtocolNumber, o); err != nil {
			return nil, c.fail(err)
		}
	}
	c.link = channel.New(queued, uint32(mtu), "")
	if err := c.st.CreateNIC(nic, c.link); err != nil {
		return nil, c.fail(err)
	}
	// Answer for every address, as the apps' packets are for servers elsewhere.
	if err := c.st.SetPromiscuousMode(nic, true); err != nil {
		return nil, c.fail(err)
	}
	if err := c.st.SetSpoofing(nic, true); err != nil {
		return nil, c.fail(err)
	}
	c.st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}})
	c.st.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(c.st, 0, maxConnecting, c.tcp).HandlePacket)
	c.st.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(c.st, c.udp).HandlePacket)
	c.wg.Add(1)
	go c.write(tun)
	return c, nil
}

func (c *Carrier) fail(err tcpip.Error) error {
	c.end()
	c.st.Destroy()
	return fmt.Errorf("carry: %s", err)
}

// Close ends every connection.
func (c *Carrier) Close() {
	c.end()
	c.wg.Wait()
	c.st.Destroy()
}

// write sends the stack's packets to the TUN device.
func (c *Carrier) write(tun io.Writer) {
	defer c.wg.Done()
	for {
		pkt := c.link.ReadContext(c.ctx)
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		pkt.DecRef()
		tun.Write(v.AsSlice())
		v.Release()
	}
}

// Packet takes IP packet p if it's one to carry, and says whether it was. It
// keeps no reference to p.
func (c *Carrier) Packet(p []byte) bool {
	if len(p) < header.IPv4MinimumSize || p[0]>>4 != 4 {
		return false
	}
	if p[9] != uint8(header.TCPProtocolNumber) && p[9] != uint8(header.UDPProtocolNumber) {
		return false
	}
	if netip.AddrFrom4([4]byte(p[12:16])) != c.client || !c.carries(netip.AddrFrom4([4]byte(p[16:20]))) {
		return false
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
	c.link.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
	return true
}

func (c *Carrier) carries(a netip.Addr) bool {
	for _, p := range c.to {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// server is where the app wants to connect: the stack's own end of it.
func server(id stack.TransportEndpointID) string {
	return id.Local.String()
}

// tcp carries one TCP connection. The app's is only accepted once the outside
// one is, so an app sees a server that doesn't answer or refuses as it is.
func (c *Carrier) tcp(r *tcp.ForwarderRequest) {
	out, err := c.dial(c.ctx, "tcp4", server(r.ID()))
	if err != nil {
		r.Complete(true)
		return
	}
	defer out.Close()
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	in := gonet.NewTCPConn(&wq, ep)
	defer in.Close()
	stop := context.AfterFunc(c.ctx, func() { in.Close(); out.Close() })
	defer stop()

	done := make(chan struct{})
	go func() {
		defer close(done)
		pass(out, in)
	}()
	pass(in, out)
	<-done
}

// pass copies from src to dst. At src's end it ends that direction alone, as
// the other may have more to send; when the connection broke, it ends both.
func pass(dst, src net.Conn) {
	_, err := io.Copy(dst, src)
	w, ok := dst.(interface{ CloseWrite() error })
	if err == nil && ok {
		w.CloseWrite()
		return
	}
	dst.Close()
	src.Close()
}

// udp carries one UDP flow: an app's port and one server's.
func (c *Carrier) udp(r *udp.ForwarderRequest) bool {
	if c.udps.Add(1) > maxUDP {
		c.udps.Add(-1)
		return false
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		c.udps.Add(-1)
		return true
	}
	in := gonet.NewUDPConn(&wq, ep)
	to := server(r.ID())
	go func() {
		defer c.udps.Add(-1)
		defer in.Close()
		out, err := c.dial(c.ctx, "udp4", to)
		if err != nil {
			return
		}
		defer out.Close()
		stop := context.AfterFunc(c.ctx, func() { in.Close(); out.Close() })
		defer stop()
		var last atomic.Int64
		last.Store(time.Now().UnixNano())
		done := make(chan struct{})
		go func() {
			defer close(done)
			passUDP(out, in, &last)
		}()
		passUDP(in, out, &last)
		<-done
	}()
	return true
}

// passUDP copies datagrams from src to dst until the flow, both ways together,
// has been idle for udpIdle or its connection breaks, as it does when the
// phone changes networks: the app's next datagram then starts a new flow.
func passUDP(dst, src net.Conn, last *atomic.Int64) {
	defer dst.Close()
	defer src.Close()
	buf := make([]byte, 2048)
	for {
		src.SetReadDeadline(time.Unix(0, last.Load()).Add(udpIdle))
		n, err := src.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, last.Load())) < udpIdle {
				continue
			}
			return
		}
		last.Store(time.Now().UnixNano())
		if _, err := dst.Write(buf[:n]); err != nil {
			return
		}
	}
}
