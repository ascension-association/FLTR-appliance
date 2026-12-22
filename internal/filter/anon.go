package filter

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// AnonymousList is FireHOL's firehol_anonymous: open proxies, VPN and Tor
// exits, and other anonymizers, from IP2Location's IP2Proxy LITE, DroneBL
// and FireHOL's proxy lists. With some 3 million mostly single addresses it
// is far too large for the nftables range sets: network protection keeps it
// in memory instead (AnonSet), checks the connections devices make against
// it, and blocks just the servers they reach (see network's anonWatch).
const AnonymousList = "https://iplists.firehol.org/files/firehol_anonymous.netset"

// AnonSet is a large IPv4 address list held compactly in memory: single
// addresses in one sorted slice, ranges in another, 4 bytes an address and
// 8 a range. It is read-only once built, so safe for concurrent use.
type AnonSet struct {
	single     []uint32 // sorted
	start, end []uint32 // sorted by start, merged: no overlaps
}

// LoadAnonSet fetches an IPv4 CIDR list (gzip ok) into an AnonSet, without
// ever holding the whole text.
func LoadAnonSet(url string) (*AnonSet, error) {
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: status %s", url, resp.Status)
	}
	br := bufio.NewReaderSize(resp.Body, 64*1024)
	var r io.Reader = br
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("gunzip %s: %w", url, err)
		}
		defer gz.Close()
		r = gz
	}
	s, err := ParseAnonSet(capped(r, maxFeedBytes))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", url, err)
	}
	return s, nil
}

// ParseAnonSet reads one IPv4 address or CIDR prefix per line; comments,
// blanks, IPv6 and reserved ranges (see IsReservedPrefix) are skipped.
func ParseAnonSet(r io.Reader) (*AnonSet, error) {
	s := &AnonSet{}
	type rng struct{ a, b uint32 }
	var ranges []rng
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		p, ok := parseCIDRLine(line)
		if !ok || !p.Addr().Is4() || p.Bits() == 0 || IsReservedPrefix(p) {
			continue
		}
		a := v4Uint(p.Addr())
		if p.Bits() == 32 {
			s.single = append(s.single, a)
			continue
		}
		ranges = append(ranges, rng{a, a | (1<<(32-p.Bits()) - 1)})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	slices.Sort(s.single)
	s.single = slices.Compact(s.single)
	slices.SortFunc(ranges, func(x, y rng) int {
		switch {
		case x.a < y.a:
			return -1
		case x.a > y.a:
			return 1
		}
		return 0
	})
	for _, r := range ranges {
		if n := len(s.end); n > 0 && uint64(r.a) <= uint64(s.end[n-1])+1 {
			s.end[n-1] = max(s.end[n-1], r.b)
			continue
		}
		s.start, s.end = append(s.start, r.a), append(s.end, r.b)
	}
	// Ranges hold most of what they cover; singles inside them are dropped.
	s.single = slices.DeleteFunc(s.single, s.inRange)
	// Copies: the slices grew while reading, and their arrays may be far
	// larger than what's kept.
	s.single = slices.Clone(s.single)
	s.start, s.end = slices.Clone(s.start), slices.Clone(s.end)
	return s, nil
}

// Contains reports whether addr is listed. IPv4-mapped IPv6 addresses count
// as IPv4; other IPv6 addresses are never listed.
func (s *AnonSet) Contains(addr netip.Addr) bool {
	if s == nil {
		return false
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return false
	}
	a := v4Uint(addr)
	if _, ok := slices.BinarySearch(s.single, a); ok {
		return true
	}
	return s.inRange(a)
}

func (s *AnonSet) inRange(a uint32) bool {
	i, found := slices.BinarySearch(s.start, a)
	if found {
		return true
	}
	return i > 0 && a <= s.end[i-1]
}

// Len returns how many single addresses and ranges the set holds.
func (s *AnonSet) Len() (singles, ranges int) {
	if s == nil {
		return 0, 0
	}
	return len(s.single), len(s.start)
}

func v4Uint(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}
