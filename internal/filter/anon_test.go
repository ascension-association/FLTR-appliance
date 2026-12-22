package filter

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestAnonSet(t *testing.T) {
	list := `# firehol_anonymous
203.0.113.0/24
198.51.100.7
5.6.7.8
5.6.7.8
5.6.7.9/32
10.0.0.0/8
192.168.1.1
1.2.0.0/16
1.2.3.4
1.3.0.0/16
2001:db8::/32
0.0.0.0/0
not an address
`
	s, err := ParseAnonSet(strings.NewReader(list))
	if err != nil {
		t.Fatal(err)
	}
	// 1.2.0.0/16 and 1.3.0.0/16 merge; 1.2.3.4 is inside them; the
	// reserved, documentation and IPv6 lines are skipped.
	if singles, ranges := s.Len(); singles != 2 || ranges != 1 {
		t.Errorf("Len() = %d singles, %d ranges, want 2, 1", singles, ranges)
	}
	for addr, want := range map[string]bool{
		"5.6.7.8": true, "5.6.7.9": true, "5.6.7.10": false,
		"1.2.0.0": true, "1.2.255.255": true, "1.3.200.1": true, "1.4.0.0": false, "1.1.255.255": false,
		"::ffff:5.6.7.8": true,
		"10.1.2.3":       false, "192.168.1.1": false, "203.0.113.5": false, "198.51.100.7": false,
		"2001:db8::1": false, "8.8.8.8": false,
	} {
		if got := s.Contains(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Contains(%s) = %v, want %v", addr, got, want)
		}
	}
	var none *AnonSet
	if none.Contains(netip.MustParseAddr("5.6.7.8")) {
		t.Error("a nil set lists something")
	}
}

// A feed that decompresses past the limit fails to load, so the list in
// place stays, rather than loading a cut-off list.
func TestFeedTooBig(t *testing.T) {
	big := strings.Repeat("5.6.7.8\n", 1000)
	if _, err := ParseAnonSet(capped(strings.NewReader(big), int64(len(big)))); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	if _, err := ParseAnonSet(capped(strings.NewReader(big), int64(len(big)-1))); !errors.Is(err, errFeedTooBig) {
		t.Errorf("past the limit: %v, want errFeedTooBig", err)
	}
}
