package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	relayv2 "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"

	"github.com/ascension-association/FLTR-appliance/internal/remote"
	"github.com/ascension-association/FLTR-appliance/p2p"
)

// TestServe carries HTTPS from a loopback port to an appliance's API
// through a relay, as the app does away from home.
func TestServe(t *testing.T) {
	if testing.Short() {
		t.Skip("starts libp2p hosts")
	}
	rl, err := libp2p.New(append(p2p.HostOptions(), libp2p.ListenAddrStrings("/ip4/127.0.0.1/udp/0/quic-v1"), libp2p.ForceReachabilityPublic())...)
	if err != nil {
		t.Fatal(err)
	}
	defer rl.Close()
	if _, err := relayv2.New(rl); err != nil {
		t.Fatal(err)
	}
	relayAddr := rl.Addrs()[0].String() + "/p2p/" + rl.ID().String()

	// The appliance: an HTTPS server on the remote host's listener.
	app, err := remote.New(remote.Config{KeyPath: filepath.Join(t.TempDir(), "remote.key"), Relays: []string{relayAddr}})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello %s", r.RemoteAddr)
	}))
	srv.Listener = app.Listener()
	srv.StartTLS()
	defer srv.Close()

	key, _, _ := crypto.GenerateEd25519Key(nil)
	b, _ := crypto.MarshalPrivateKey(key)
	phone, _ := peer.IDFromPrivateKey(key)
	app.SetPhones([]peer.ID{phone})

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- serve([]string{"-appliance", app.ID().String(), "-relays", relayAddr}, inR, outW)
	}()
	fmt.Fprintln(inW, base64.StdEncoding.EncodeToString(b))
	line, err := bufio.NewReader(outR).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "listening 127.0.0.1:") {
		t.Fatalf("first line %q, %v", line, err)
	}
	addr := strings.TrimSpace(strings.TrimPrefix(line, "listening "))

	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	var resp *http.Response
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if resp, err = c.Get("https://" + addr + "/"); err == nil || time.Now().After(deadline) {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if want := "hello " + phone.String(); string(body) != want {
		t.Errorf("got %q, want %q", body, want)
	}

	inW.Close() // the app went away
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("serve = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("serve kept running after its standard input closed")
	}
}
