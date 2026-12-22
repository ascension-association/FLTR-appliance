package devinfo

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
)

//go:generate sh ../../scripts/update-oui.sh

// oui.txt.gz holds the IEEE MAC address registries, from gen_oui.go.
//
//go:embed oui.txt.gz
var ouiGz []byte

// ouiTable is one registry's assignments: MA-S (36-bit prefixes), MA-M
// (28) or MA-L (24).
type ouiTable struct {
	bits  int
	keys  []uint64 // sorted prefixes
	names []string // names[i] is keys[i]'s company
}

var (
	ouiOnce   sync.Once
	ouiTables = []*ouiTable{{bits: 36}, {bits: 28}, {bits: 24}} // most specific first
)

func loadOUI() {
	zr, err := gzip.NewReader(bytes.NewReader(ouiGz))
	if err != nil {
		return
	}
	names := map[string]string{} // share each company's string
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		hex, name, ok := strings.Cut(sc.Text(), "\t")
		k, err := strconv.ParseUint(hex, 16, 64)
		if !ok || err != nil {
			continue
		}
		if n, ok := names[name]; ok {
			name = n
		} else {
			names[name] = name
		}
		for _, t := range ouiTables {
			if len(hex)*4 == t.bits {
				t.keys = append(t.keys, k)
				t.names = append(t.names, name)
			}
		}
	}
}

// Vendor returns the company the IEEE assigned mac's prefix to, or "" if
// none did. A private address (see Private) has no vendor.
func Vendor(mac net.HardwareAddr) string {
	if len(mac) != 6 || Private(mac) {
		return ""
	}
	ouiOnce.Do(loadOUI)
	var v uint64
	for _, b := range mac {
		v = v<<8 | uint64(b)
	}
	for _, t := range ouiTables {
		k := v >> (48 - t.bits)
		i := sort.Search(len(t.keys), func(i int) bool { return t.keys[i] >= k })
		if i < len(t.keys) && t.keys[i] == k {
			return t.names[i]
		}
	}
	return ""
}

// Private reports whether mac is locally administered rather than assigned
// by a manufacturer, as the random "private" addresses phones and laptops
// use on each Wi-Fi network are.
func Private(mac net.HardwareAddr) bool { return len(mac) > 0 && mac[0]&0x02 != 0 }

// companySuffixes are dropped from the end of company names, repeatedly.
var companySuffixes = []string{
	"co., ltd.", "co.,ltd.", "co., ltd", "co.,ltd", "co. ltd.", "co ltd", "co.",
	"inc.", "inc", "corporation", "corp.", "corp", "ltd.", "ltd", "limited",
	"llc", "l.l.c.", "gmbh", "ag", "s.a.", "s.p.a.", "b.v.", "bv", "ab", "oy", "a/s", "pty", "plc", "k.k.",
}

// maxCompany bounds the company names ShortCompany takes, in bytes: far
// more than any registered name needs.
const maxCompany = 256

// ShortCompany shortens a registered company name for showing next to a
// device: "Apple, Inc." -> "Apple", "Hon Hai Precision Ind. Co.,Ltd." ->
// "Hon Hai Precision Ind.".
func ShortCompany(s string) string {
	// A device names its own manufacturer, so only so much is taken: every
	// suffix dropped below scans what's left again.
	if len(s) > maxCompany {
		s = strings.ToValidUTF8(s[:maxCompany], "")
	}
	s = strings.Join(strings.Fields(s), " ")
	for {
		t := strings.TrimRight(s, " ,")
		low := strings.ToLower(t)
		for _, suf := range companySuffixes {
			if strings.HasSuffix(low, suf) && (len(low) == len(suf) || strings.ContainsAny(low[len(low)-len(suf)-1:len(low)-len(suf)], " ,")) {
				t = t[:len(t)-len(suf)]
				break
			}
		}
		t = strings.TrimRight(t, " ,")
		if t == s || t == "" {
			return s
		}
		s = t
	}
}
