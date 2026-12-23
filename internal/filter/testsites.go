package filter

import "slices"

// A TestSite is a harmless site FLTR blocks as Category, for a parent to
// check that blocking works: visiting exampleadultsite.com should be
// blocked, and reported, as an adult site.
type TestSite struct {
	Domain   string
	Category string
}

// TestSites are Cisco Umbrella's (OpenDNS's) DNS filtering test domains,
// and WICAR's harmless exploit samples.
var TestSites = []TestSite{
	{"exampleadultsite.com", categoryAdultContent},
	{"examplemalwaredomain.com", "Malware"},
	{"examplebotnetdomain.com", "Malware"},
	{"malware.wicar.org", "Malware"},
	{"internetbadguys.com", "Phishing"},
}

// TestPage is FLTR's own test page, which says how to fix protection when it
// loads. It's force-blocked, and locked, so that no allow makes a working
// filter look broken; and it has a category of its own, so that trying it
// isn't reported as a visit to an adult or malware site.
const TestPage = "test.fltr.us"

// TestPageSource blocks TestPage, whatever the lists.
func TestPageSource() DomainSource {
	return DomainSource{Name: SourceTestPage, Domains: []string{TestPage}, Force: true}
}

// testSourcePrefix starts the names of TestSources' sources, followed by
// their category.
const testSourcePrefix = "test sites: "

// TestSources returns the test sites to block for the domain lists urls:
// each as its category, and only when one of urls has that category, so a
// test site shows whether those lists are in effect.
func TestSources(urls []string) []DomainSource {
	var srcs []DomainSource
	for _, t := range TestSites {
		if !slices.ContainsFunc(urls, func(u string) bool { return DescribeList(u).Category == t.Category }) {
			continue
		}
		name := testSourcePrefix + t.Category
		i := slices.IndexFunc(srcs, func(s DomainSource) bool { return s.Name == name })
		if i < 0 {
			srcs = append(srcs, DomainSource{Name: name})
			i = len(srcs) - 1
		}
		srcs[i].Domains = append(srcs[i].Domains, t.Domain)
	}
	return srcs
}
