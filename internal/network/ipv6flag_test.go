package network

import (
	"flag"
	"testing"
)

func TestIPv6Flag(t *testing.T) {
	for _, tc := range []struct {
		args               []string
		steering, bridging bool // allowed when steering, in bridge mode
	}{
		{nil, false, true},
		{[]string{"-ipv6=auto"}, false, true},
		{[]string{"-ipv6"}, true, true},
		{[]string{"-ipv6=true"}, true, true},
		{[]string{"-ipv6=false"}, false, false},
	} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		f := ipv6Flag("auto")
		fs.Var(&f, "ipv6", "")
		if err := fs.Parse(tc.args); err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		if got := f.allowed(true); got != tc.steering {
			t.Errorf("%v steering: allowed = %v, want %v", tc.args, got, tc.steering)
		}
		if got := f.allowed(false); got != tc.bridging {
			t.Errorf("%v bridge mode: allowed = %v, want %v", tc.args, got, tc.bridging)
		}
	}
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	f := ipv6Flag("auto")
	fs.Var(&f, "ipv6", "")
	fs.SetOutput(nopWriter{})
	if err := fs.Parse([]string{"-ipv6=maybe"}); err == nil {
		t.Error("-ipv6=maybe accepted")
	}
}

type nopWriter struct{}

func (nopWriter) Write(b []byte) (int, error) { return len(b), nil }
