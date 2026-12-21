// Command fltr-away is the FLTR app's way to its appliance away from home
// (FLTR 0.5.0). The Android app ships it as a native library (it's plain
// Go, without cgo) and runs it while it needs it:
//
//	fltr-away newkey
//
// prints a new key for the phone (base64) and its peer ID, one per line.
// The app keeps the key encrypted with the Android Keystore, and registers
// the peer ID with the appliance (PUT /remote/phones/{peer_id}) on the
// home network.
//
//	fltr-away serve -appliance PEER_ID [-relays /dnsaddr/relay.fltr.us] [-idle 5m]
//
// reads the key from the first line of its standard input, listens on a
// loopback port and prints "listening 127.0.0.1:PORT". Each connection to
// it is carried to the appliance's app API over libp2p, through FLTR's
// relays or directly once hole punching works, so the app runs its usual
// pinned TLS connection over it. It exits when its standard input closes,
// so it never outlives the app, or after -idle without a connection.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/ascension-association/FLTR-appliance/p2p"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("fltr-away: ")
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "newkey":
		err = newKey()
	case "serve":
		err = serve(os.Args[2:], os.Stdin, os.Stdout)
	default:
		usage()
	}
	if err != nil {
		log.Fatal(err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: fltr-away newkey\n       fltr-away serve -appliance PEER_ID [-relays ADDRS] [-idle 5m] < key")
	os.Exit(2)
}

func newKey() error {
	k, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return err
	}
	b, err := crypto.MarshalPrivateKey(k)
	if err != nil {
		return err
	}
	pid, err := peer.IDFromPrivateKey(k)
	if err != nil {
		return err
	}
	fmt.Println(base64.StdEncoding.EncodeToString(b))
	fmt.Println(pid)
	return nil
}

func serve(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	appliance := fs.String("appliance", "", "the appliance's peer ID (GET /remote's peer_id)")
	relays := fs.String("relays", p2p.Relays, "relay addresses, comma-separated")
	idle := fs.Duration("idle", 5*time.Minute, "exit after this long without a connection (0: never)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	in := bufio.NewReader(stdin)
	line, err := in.ReadString('\n')
	if err != nil {
		return errors.New("want the key (base64) on the first line of standard input")
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(line))
	if err != nil {
		return fmt.Errorf("the key: %w", err)
	}
	key, err := crypto.UnmarshalPrivateKey(b)
	if err != nil {
		return fmt.Errorf("the key: %w", err)
	}
	target, err := peer.Decode(*appliance)
	if err != nil {
		return fmt.Errorf("-appliance: %w", err)
	}
	h, err := libp2p.New(append(p2p.HostOptions(),
		libp2p.Identity(key),
		libp2p.ListenAddrStrings(p2p.ListenAddrs(0)...),
		libp2p.EnableHolePunching(),
		libp2p.UserAgent("fltr-app"),
	)...)
	if err != nil {
		return err
	}
	defer h.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "listening %s\n", ln.Addr())

	ctx, cancel := context.WithCancel(context.Background())
	go func() { // the app closes our standard input, or dies
		io.Copy(io.Discard, in)
		cancel()
		ln.Close()
	}()
	var active atomic.Int64 // connections open
	last := atomic.Int64{}  // when the last one closed or opened
	last.Store(time.Now().UnixNano())
	if *idle > 0 {
		go func() {
			for range time.Tick(*idle / 10) {
				if active.Load() == 0 && time.Since(time.Unix(0, last.Load())) > *idle {
					cancel()
					ln.Close()
					return
				}
			}
		}()
	}
	rs := &relaySet{addrs: strings.Split(*relays, ",")}
	go rs.get(ctx) // look the relays up before the first request needs them
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		active.Add(1)
		last.Store(time.Now().UnixNano())
		go func() {
			forward(ctx, h, rs, target, c)
			last.Store(time.Now().UnixNano())
			active.Add(-1)
		}()
	}
}

// relaySet looks the relays up once, retrying until it can.
type relaySet struct {
	addrs []string
	mu    sync.Mutex
	got   []peer.AddrInfo
}

func (r *relaySet) get(ctx context.Context) ([]peer.AddrInfo, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.got != nil {
		return r.got, nil
	}
	lctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	got, err := p2p.ResolveRelays(lctx, nil, r.addrs...)
	if err != nil {
		return nil, fmt.Errorf("finding FLTR's relays: %w", err)
	}
	r.got = got
	return got, nil
}

// forward carries c to the appliance's app API.
func forward(ctx context.Context, h host.Host, rs *relaySet, target peer.ID, c net.Conn) {
	defer c.Close()
	relays, err := rs.get(ctx)
	if err != nil {
		log.Print(err)
		return
	}
	dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	s, err := p2p.DialAPI(dctx, h, relays, target)
	cancel()
	if err != nil {
		log.Print(err)
		return
	}
	defer s.Close()
	done := make(chan struct{}, 2)
	go func() { io.Copy(s, c); closeWrite(s); done <- struct{}{} }()
	go func() { io.Copy(c, s); closeWrite(c); done <- struct{}{} }()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
}
