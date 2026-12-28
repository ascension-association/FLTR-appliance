package carry

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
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
)

var (
	client = netip.MustParseAddr("10.111.222.2")
	meta   = netip.MustParsePrefix("157.240.0.0/17")
	relay  = netip.MustParseAddr("157.240.1.2")
)

// phone is the apps' side of the VPN: a network stack of its own, at the
// VPN's address, whose packets go to the Carrier.
type phone struct {
	st   *stack.Stack
	link *channel.Endpoint

	mu      sync.Mutex
	refused int
}

// Write takes the Carrier's packets, as the TUN device does.
func (p *phone) Write(b []byte) (int, error) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	p.link.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
	return len(b), nil
}

func newPhone(t *testing.T, dial func(ctx context.Context, network, addr string) (net.Conn, error)) (*phone, *Carrier) {
	t.Helper()
	p := &phone{link: channel.New(512, 1500, "")}
	p.st = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if err := p.st.CreateNIC(nic, p.link); err != nil {
		t.Fatal(err)
	}
	addr := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(client, 32)}
	if err := p.st.AddProtocolAddress(nic, addr, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	p.st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}})
	c, err := New(p, 1500, client, []netip.Prefix{meta}, dial)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			pkt := p.link.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			pkt.DecRef()
			if !c.Packet(v.AsSlice()) {
				p.mu.Lock()
				p.refused++
				p.mu.Unlock()
			}
			v.Release()
		}
	}()
	t.Cleanup(func() { cancel(); <-done; c.Close(); p.st.Destroy() })
	return p, c
}

func full(a netip.Addr, port uint16) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: nic, Addr: tcpip.AddrFromSlice(a.AsSlice()), Port: port}
}

// to dials local instead of the server asked for, and keeps what was asked.
func to(local string, asked *[]string) func(context.Context, string, string) (net.Conn, error) {
	var mu sync.Mutex
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		*asked = append(*asked, network+" "+addr)
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, local)
	}
}

func TestTCP(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			s, err := ln.Accept()
			if err != nil {
				return
			}
			// Answers only once the app has finished sending.
			go func() { b, _ := io.ReadAll(s); s.Write(b); s.Close() }()
		}
	}()
	var asked []string
	p, _ := newPhone(t, to(ln.Addr().String(), &asked))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, p.st, full(relay, 3478), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	sent := make([]byte, 3<<20)
	rand.Read(sent)
	if _, err := conn.Write(sent); err != nil {
		t.Fatal(err)
	}
	conn.CloseWrite()
	got, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(got, sent) {
		t.Fatalf("got %d bytes back of %d, err %v", len(got), len(sent), err)
	}
	if len(asked) != 1 || asked[0] != "tcp4 157.240.1.2:3478" {
		t.Errorf("connected to %v", asked)
	}
}

func TestTCPRefused(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close() // nothing listens there now
	var asked []string
	p, _ := newPhone(t, to(ln.Addr().String(), &asked))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if conn, err := gonet.DialContextTCP(ctx, p.st, full(relay, 443), ipv4.ProtocolNumber); err == nil {
		conn.Close()
		t.Fatal("connected to a server that refuses")
	}
	if ctx.Err() != nil {
		t.Error("the refusal took until the timeout")
	}
}

func TestUDP(t *testing.T) {
	s, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, a, err := s.ReadFrom(b)
			if err != nil {
				return
			}
			s.WriteTo(b[:n], a)
		}
	}()
	var asked []string
	p, _ := newPhone(t, to(s.LocalAddr().String(), &asked))
	raddr := full(relay, 3478)
	conn, err := gonet.DialUDP(p.st, nil, &raddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	b := make([]byte, 2048)
	for i := range 200 {
		sent := bytes.Repeat([]byte{byte(i)}, 1200)
		if _, err := conn.Write(sent); err != nil {
			t.Fatal(err)
		}
		n, err := conn.Read(b)
		if err != nil || !bytes.Equal(b[:n], sent) {
			t.Fatalf("datagram %d: got %d bytes, err %v", i, n, err)
		}
	}
	if len(asked) != 1 || asked[0] != "udp4 157.240.1.2:3478" {
		t.Errorf("one flow made %v", asked)
	}
}

// Only the VPN's own address, and only the networks named, are carried.
func TestOnlyItsNetworks(t *testing.T) {
	var asked []string
	_, c := newPhone(t, to("127.0.0.1:1", &asked))
	pkt := func(src, dst string, proto byte) []byte {
		p := make([]byte, 40)
		p[0], p[3], p[8], p[9] = 0x45, 40, 64, proto
		s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
		copy(p[12:], s[:])
		copy(p[16:], d[:])
		return p
	}
	v6 := make([]byte, 60)
	v6[0], v6[6] = 0x60, 6
	for name, p := range map[string][]byte{
		"another network": pkt("10.111.222.2", "93.184.215.14", 6),
		"another sender":  pkt("192.168.1.5", "157.240.1.2", 6),
		"ping":            pkt("10.111.222.2", "157.240.1.2", 1),
		"IPv6":            v6,
		"empty":           nil,
		"cut short":       {0x45, 0, 0},
	} {
		if c.Packet(p) {
			t.Errorf("%s: carried", name)
		}
	}
	if !c.Packet(pkt("10.111.222.2", "157.240.1.2", 17)) {
		t.Error("a datagram to its network wasn't carried")
	}
}
