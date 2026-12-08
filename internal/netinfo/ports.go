package netinfo

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Port is one physical network port: its link and its loss counters since
// boot, from /sys/class/net.
type Port struct {
	Name      string
	Up        bool   // a cable is connected and the link is up
	SpeedMbps int    // negotiated speed; 0 when down or unknown
	Duplex    string // "full", "half" or ""
	Loss      PortLoss
}

// PortLoss counts the packets a port lost, by cause.
type PortLoss struct {
	Missed    uint64 // the port ran out of receive buffers, as with bursts it can't take in
	Dropped   uint64 // dropped on receive by the kernel or driver
	CRC       uint64 // damaged on the wire: a bad cable or connector
	Frame     uint64 // malformed on the wire
	FIFO      uint64 // the port's receive FIFO overflowed
	Over      uint64 // the port's receive ring overflowed
	TxDropped uint64 // dropped on send
	TxErrors  uint64 // failed to send
}

// Sub returns the counts in l that are new since prev. A counter that went
// down (the driver reset it) counts from zero.
func (l PortLoss) Sub(prev PortLoss) PortLoss {
	d := func(a, b uint64) uint64 {
		if a < b {
			return a
		}
		return a - b
	}
	return PortLoss{d(l.Missed, prev.Missed), d(l.Dropped, prev.Dropped), d(l.CRC, prev.CRC), d(l.Frame, prev.Frame),
		d(l.FIFO, prev.FIFO), d(l.Over, prev.Over), d(l.TxDropped, prev.TxDropped), d(l.TxErrors, prev.TxErrors)}
}

// Ports returns the physical ports: those backed by a device, so not
// loopback, bridges or virtual links. Sorted by name.
func Ports() []Port {
	dir := filepath.Join(sysfs, "class/net")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var ports []Port
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if _, err := os.Stat(filepath.Join(p, "device")); err != nil {
			continue
		}
		port := Port{Name: e.Name(), Up: readTrim(p, "carrier") == "1"}
		if port.Up {
			if v, err := strconv.Atoi(readTrim(p, "speed")); err == nil && v > 0 {
				port.SpeedMbps = v
			}
			if d := readTrim(p, "duplex"); d == "full" || d == "half" {
				port.Duplex = d
			}
		}
		s := filepath.Join(p, "statistics")
		port.Loss = PortLoss{
			Missed:    readCount(s, "rx_missed_errors"),
			Dropped:   readCount(s, "rx_dropped"),
			CRC:       readCount(s, "rx_crc_errors"),
			Frame:     readCount(s, "rx_frame_errors"),
			FIFO:      readCount(s, "rx_fifo_errors"),
			Over:      readCount(s, "rx_over_errors"),
			TxDropped: readCount(s, "tx_dropped"),
			TxErrors:  readCount(s, "tx_errors"),
		}
		ports = append(ports, port)
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i].Name < ports[j].Name })
	return ports
}

// SoftnetDropped returns how many incoming packets the kernel dropped since
// boot because a CPU's input backlog was full, summed over all CPUs.
func SoftnetDropped() uint64 {
	b, err := os.ReadFile(filepath.Join(procfs, "net/softnet_stat"))
	if err != nil {
		return 0
	}
	var n uint64
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if v, err := strconv.ParseUint(f[1], 16, 32); err == nil {
			n += v
		}
	}
	return n
}

func readTrim(dir, name string) string {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func readCount(dir, name string) uint64 {
	v, _ := strconv.ParseUint(readTrim(dir, name), 10, 64)
	return v
}
