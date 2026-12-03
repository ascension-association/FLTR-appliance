package steer

import (
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestKnown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "steered.json")
	now := time.Date(2026, 12, 2, 22, 0, 0, 0, time.UTC)
	k := LoadKnown(path)
	k.now = func() time.Time { return now }
	phone, _ := net.ParseMAC("a6:db:95:7d:79:2a")
	laptop, _ := net.ParseMAC("fc:34:97:e2:68:1f")
	k.Saw(netip.MustParseAddr("192.168.31.180"), phone)
	k.Saw(netip.MustParseAddr("192.168.31.148"), laptop)
	if err := k.Save(); err != nil {
		t.Fatal(err)
	}

	// After a restart: both come back, without answering anything.
	k2 := LoadKnown(path)
	k2.now = func() time.Time { return now.Add(time.Hour) }
	got := k2.Targets()
	if len(got) != 2 || got[0].IP.String() != "192.168.31.148" || got[1].MAC.String() != phone.String() {
		t.Fatalf("targets = %v", got)
	}

	// The laptop keeps showing up; the phone isn't seen for a month.
	k2.now = func() time.Time { return now.Add(31 * 24 * time.Hour) }
	k2.Saw(netip.MustParseAddr("192.168.31.148"), laptop)
	if err := k2.Save(); err != nil {
		t.Fatal(err)
	}
	k3 := LoadKnown(path)
	k3.now = k2.now
	if got := k3.Targets(); len(got) != 1 || got[0].IP.String() != "192.168.31.148" {
		t.Errorf("after a month = %v", got)
	}

	// A broken or missing file knows nobody.
	if got := LoadKnown(filepath.Join(t.TempDir(), "missing.json")).Targets(); len(got) != 0 {
		t.Errorf("missing file = %v", got)
	}
}
