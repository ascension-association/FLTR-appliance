package filter

import (
	"slices"
	"strings"
	"testing"
)

func TestTestSources(t *testing.T) {
	srcs := TestSources(DefaultBlocklists)
	want := map[string][]string{
		"Adult content": {"exampleadultsite.com"},
		"Malware":       {"examplemalwaredomain.com", "examplebotnetdomain.com", "malware.wicar.org"},
		"Phishing":      {"internetbadguys.com"},
	}
	if len(srcs) != len(want) {
		t.Fatalf("sources = %+v", srcs)
	}
	for _, s := range srcs {
		li := DescribeList(s.Name)
		if !slices.Equal(s.Domains, want[li.Category]) || li.Name != "FLTR's test sites" || li.Quiet {
			t.Errorf("source %q (%+v) = %v", s.Name, li, s.Domains)
		}
	}

	// Without an adult list, the adult test site isn't blocked.
	noAdult := slices.DeleteFunc(slices.Clone(DefaultBlocklists), func(u string) bool { return strings.Contains(u, "nsfw") })
	for _, s := range TestSources(noAdult) {
		if slices.Contains(s.Domains, "exampleadultsite.com") {
			t.Errorf("exampleadultsite.com blocked without an adult list: %+v", s)
		}
	}
}

func TestTestSiteReportedAsItsCategory(t *testing.T) {
	b := NewBlocklist()
	for _, s := range TestSources([]string{"https://nsfw.oisd.nl/"}) {
		for _, d := range s.Domains {
			b.AddFrom(s.Name, d)
		}
	}
	src, entry, ok := b.Source("www.exampleadultsite.com.")
	if !ok || entry != "exampleadultsite.com" || DescribeList(src).Category != "Adult content" || !DescribeList(src).Locked() {
		t.Errorf("source = %q, %q, %v", src, entry, ok)
	}
}
