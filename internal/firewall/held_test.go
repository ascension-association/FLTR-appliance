package firewall

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestHeldRules installs the table with a held device and checks the kernel
// took the held chain. It needs CAP_NET_ADMIN in a throwaway network
// namespace, e.g.
//
//	FLTR_NFT_TEST=1 unshare -Urn go test -run Held ./internal/firewall
func TestHeldRules(t *testing.T) {
	if os.Getenv("FLTR_NFT_TEST") == "" {
		t.Skip("set FLTR_NFT_TEST=1 and run in a network namespace with CAP_NET_ADMIN")
	}
	fw, err := Setup(Options{Table: "fltr_test", Mode: ModeLog, Group: 5, Packets: 32, BlockTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	plug, plug6 := netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("2001:db8::20")
	if err := fw.SetHeld([]netip.Addr{plug, plug6}); err != nil {
		t.Fatal(err)
	}
	if err := fw.AllowHeld(plug, []netip.Addr{netip.MustParseAddr("34.1.1.1"), netip.MustParseAddr("2001:db8::1")}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := fw.AllowHeld(plug6, []netip.Addr{netip.MustParseAddr("2001:db8::1")}, time.Hour); err != nil {
		t.Fatal(err)
	}
	// Reinstalling (a ruleset flush) keeps them.
	fw.mu.Lock()
	err = fw.install()
	fw.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("nft", "list", "table", "inet", "fltr_test").CombinedOutput()
	if err != nil {
		t.Skipf("nft: %v: %s", err, out)
	}
	s := string(out)
	t.Log(s)
	for _, want := range []string{
		"192.168.1.20", "192.168.1.20 . 34.1.1.1", "2001:db8::20 . 2001:db8::1",
		"jump held", "ip daddr 10.0.0.0/8 return", "ip6 daddr fe80::/10 return",
		"reject with tcp reset",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("table lacks %q", want)
		}
	}
}

// TestNewRules checks, as TestHeldRules, the rules this release adds:
// RevokeHeld, pausing replies, flows blocked until a reset and let
// through again, and allowed flows' first packets queued.
func TestNewRules(t *testing.T) {
	if os.Getenv("FLTR_NFT_TEST") == "" {
		t.Skip("set FLTR_NFT_TEST=1 and run in a network namespace with CAP_NET_ADMIN")
	}
	fw, err := Setup(Options{Table: "fltr_test2", Mode: ModeQueue, Queue: 7, Packets: 32, BlockTimeout: time.Minute, AllowTimeout: time.Minute, FailOpen: true})
	if err != nil {
		t.Skipf("queue mode: %v", err)
	}
	defer fw.Close()
	plug := netip.MustParseAddr("192.168.1.20")
	fw.SetHeld([]netip.Addr{plug})
	if err := fw.AllowHeld(plug, []netip.Addr{netip.MustParseAddr("34.1.1.1")}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := fw.RevokeHeld(plug); err != nil {
		t.Fatal(err)
	}
	router, _ := net.ParseMAC("aa:bb:cc:00:00:01")
	if err := fw.SetPause(true, []net.HardwareAddr{router}, true); err != nil {
		t.Fatal(err)
	}
	c, s := netip.MustParseAddrPort("192.168.1.30:5000"), netip.MustParseAddrPort("8.8.8.8:443")
	if err := fw.BlockFor(17, c, s, 5*time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := fw.Allow(6, c, s); err != nil {
		t.Fatal(err)
	}
	list := func() string {
		out, err := exec.Command("nft", "list", "table", "inet", "fltr_test2").CombinedOutput()
		if err != nil {
			t.Skipf("nft: %v: %s", err, out)
		}
		return string(out)
	}
	got := list()
	t.Log(got)
	if strings.Contains(got, "192.168.1.20 . 34.1.1.1") {
		t.Error("RevokeHeld left the held device's grant")
	}
	for _, want := range []string{"original, reply", "ct state ! new", "expires 4h"} {
		if !strings.Contains(got, want) {
			t.Errorf("table lacks %q", want)
		}
	}
	if err := fw.Unblock(17, c, s); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(list(), "expires 4h") {
		t.Error("Unblock left the block")
	}
}
