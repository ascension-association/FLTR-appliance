package filter

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestReplaceCIDRsOverlap widens an installed range, which the set only
// takes once the old range is gone. It needs CAP_NET_ADMIN in a throwaway
// network namespace:
//
//	FLTR_NFT_TEST=1 unshare -Urn go test -run ReplaceCIDRsOverlap ./internal/filter
func TestReplaceCIDRsOverlap(t *testing.T) {
	if os.Getenv("FLTR_NFT_TEST") == "" {
		t.Skip("set FLTR_NFT_TEST=1 and run in a network namespace with CAP_NET_ADMIN")
	}
	b, err := NewIPBlocker("fltr_cidr_test")
	if err != nil {
		t.Fatal(err)
	}
	p := func(s ...string) (out []netip.Prefix) {
		for _, x := range s {
			out = append(out, netip.MustParsePrefix(x))
		}
		return out
	}
	if err := b.BlockCIDRs(p("8.8.4.0/25", "2001:db8::/48")); err != nil {
		t.Fatal(err)
	}
	// The adjacent half merges with the installed one into a wider range.
	if err := b.ReplaceCIDRs(p("8.8.4.0/25", "8.8.4.128/25", "2001:db8::/47")); err != nil {
		t.Fatalf("widening a range: %v", err)
	}
	out, err := exec.Command("nft", "list", "set", "inet", "fltr_cidr_test", "cidr_v4").CombinedOutput()
	if err != nil {
		t.Skipf("nft: %v: %s", err, out)
	}
	if !strings.Contains(string(out), "8.8.4.0/24") {
		t.Errorf("cidr_v4 = %s, want 8.8.4.0/24", out)
	}
}
