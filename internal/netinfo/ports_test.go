package netinfo

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPorts(t *testing.T) {
	sysfs = t.TempDir()
	t.Cleanup(func() { sysfs = "/sys" })
	write := func(path, s string) {
		p := filepath.Join(sysfs, "class/net", path)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(s+"\n"), 0o600)
	}
	os.MkdirAll(filepath.Join(sysfs, "class/net/eth1/device"), 0o755)
	write("eth1/carrier", "1")
	write("eth1/speed", "100")
	write("eth1/duplex", "full")
	write("eth1/statistics/rx_missed_errors", "17")
	write("eth1/statistics/rx_crc_errors", "2")
	os.MkdirAll(filepath.Join(sysfs, "class/net/eth0/device"), 0o755)
	write("eth0/carrier", "0")
	write("eth0/duplex", "unknown")
	write("br0/carrier", "1") // virtual: skipped

	got := Ports()
	if len(got) != 2 || got[0].Name != "eth0" || got[1].Name != "eth1" {
		t.Fatalf("ports = %+v", got)
	}
	if e := got[0]; e.Up || e.SpeedMbps != 0 || e.Duplex != "" {
		t.Errorf("eth0 = %+v, want down", e)
	}
	if e := got[1]; !e.Up || e.SpeedMbps != 100 || e.Duplex != "full" || e.Loss.Missed != 17 || e.Loss.CRC != 2 {
		t.Errorf("eth1 = %+v", e)
	}
}

func TestPortLossSub(t *testing.T) {
	got := PortLoss{Missed: 20, CRC: 5, Dropped: 3}.Sub(PortLoss{Missed: 15, CRC: 5, Dropped: 9})
	if got != (PortLoss{Missed: 5, Dropped: 3}) {
		t.Fatalf("got %+v", got)
	}
}

func TestSoftnetDropped(t *testing.T) {
	procfs = t.TempDir()
	t.Cleanup(func() { procfs = "/proc" })
	os.MkdirAll(filepath.Join(procfs, "net"), 0o755)
	os.WriteFile(filepath.Join(procfs, "net/softnet_stat"), []byte("0000a000 00000002 00000010\n0000b000 0000000a 00000001\n"), 0o600)
	if n := SoftnetDropped(); n != 12 {
		t.Fatalf("got %d, want 12", n)
	}
}
