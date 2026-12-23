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

func TestTestPage(t *testing.T) {
	b := NewBlocklist()
	b.Allow("fltr.us")
	b.AddSources([]DomainSource{{Name: SourceBuiltinBlock, Domains: []string{"ads.example"}}, TestPageSource()})
	if !b.Blocked("ads.example.") {
		t.Error("AddSources skipped a source that isn't forced")
	}
	name, entry, ok := b.Source("test.fltr.us.")
	li := DescribeList(name)
	if !ok || entry != TestPage || li.Category != "FLTR test page" || li.Quiet {
		t.Errorf("source = %q (%+v), %q, %v", name, li, entry, ok)
	}
	if !b.Locked("test.fltr.us.") {
		t.Error("a parent can allow the test page")
	}
	if b.Blocked("my.fltr.us.") || b.Blocked("fltr.us.") {
		t.Error("the test page blocks the rest of fltr.us")
	}
	if n, ok := b.Categories()["FLTR test page"]; ok {
		t.Errorf("the test page counts as %d blocked sites", n)
	}
}
