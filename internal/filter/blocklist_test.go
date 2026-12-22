package filter

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseBlocklistLine(t *testing.T) {
	cases := map[string]string{
		"||example.com^":        "example.com",
		"||ads.example.com^":    "ads.example.com",
		"0.0.0.0 tracker.net":   "tracker.net",
		"127.0.0.1 bad.org":     "bad.org",
		"*.doubleclick.net":     "doubleclick.net",
		"plain-domain.com":      "plain-domain.com",
		"! comment":             "",
		"# comment":             "",
		"[Adblock Plus 2.0]":    "",
		"||example.com^$third":  "", // option rule, not a plain domain
		"/regex/":               "",
		"||example.com/path":    "",
		"localhost":             "", // no dot
		"  ||spaced.example^  ": "spaced.example",
		"bestgore.com   #Gore":  "bestgore.com",
		"lolz.guru\t#Forum":     "lolz.guru",
		"example.com##.ad":      "", // ABP cosmetic rule
	}
	for in, want := range cases {
		if got := parseBlocklistLine(in); got != want {
			t.Errorf("parseBlocklistLine(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestForceBlock(t *testing.T) {
	b := NewBlocklist()
	b.Allow("comodo.com")
	b.ForceBlock("easy-vpn.comodo.com")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("easy-vpn.comodo.com\n"))
	}))
	defer srv.Close()
	b.Reload([]string{srv.URL}, nil, nil, []string{"comodo.com"}) // force-blocks survive a reload
	if !b.Blocked("easy-vpn.comodo.com.") || !b.Blocked("x.easy-vpn.comodo.com") {
		t.Error("force-blocked domain not blocked despite allowlist")
	}
	if b.Blocked("www.comodo.com") {
		t.Error("allowlisted domain blocked")
	}
}

func TestBlocklistMatching(t *testing.T) {
	b := NewBlocklist()
	n := b.LoadReader(strings.NewReader(
		"! header\n||example.com^\n0.0.0.0 tracker.net\n*.adserver.io\n"))
	if n != 3 {
		t.Fatalf("loaded %d domains, want 3", n)
	}
	blocked := []string{
		"example.com.", "www.example.com.", "a.b.example.com",
		"tracker.net", "adserver.io", "cdn.adserver.io.",
	}
	for _, q := range blocked {
		if !b.Blocked(q) {
			t.Errorf("Blocked(%q) = false, want true", q)
		}
	}
	allowed := []string{"example.org.", "notexample.com.", "net.", "example.net."}
	for _, q := range allowed {
		if b.Blocked(q) {
			t.Errorf("Blocked(%q) = true, want false", q)
		}
	}
}

func TestBlocklistAllow(t *testing.T) {
	b := NewBlocklist()
	b.LoadReader(strings.NewReader("||oisd.nl^\n"))
	// Without an exception, the listed domain and subdomains are blocked.
	if !b.Blocked("zzztest.oisd.nl.") {
		t.Fatal("precondition: zzztest.oisd.nl should be blocked by ||oisd.nl^")
	}
	b.Allow("zzztest.oisd.nl")
	if b.Blocked("zzztest.oisd.nl.") {
		t.Error("allowlisted domain still blocked")
	}
	if b.Blocked("a.zzztest.oisd.nl.") {
		t.Error("subdomain of allowlisted domain still blocked")
	}
	// A sibling not on the allowlist stays blocked.
	if !b.Blocked("other.oisd.nl.") {
		t.Error("non-allowlisted sibling should remain blocked")
	}
}

func TestBlocklistAddCanary(t *testing.T) {
	b := NewBlocklist()
	b.Add("use-application-dns.net")
	if !b.Blocked("use-application-dns.net.") {
		t.Error("Firefox DoH canary not blocked after Add")
	}
	if b.Blocked("example.net.") {
		t.Error("unrelated domain blocked")
	}
}

func TestBlocklistCategories(t *testing.T) {
	b := NewBlocklist()
	b.AddFrom("https://nsfw.oisd.nl/", "adult.example")
	b.AddFrom("https://nsfw.oisd.nl/", "adult2.example")
	b.AddFrom(SourceVPNDomains, "vpn.example")
	b.AddFrom("https://lists.example/mine.txt", "other.example")
	b.Add("plain.example")
	got := b.Categories()
	want := map[string]int{"Adult content": 2, "VPNs & proxies": 1, "Other": 2}
	if len(got) != len(want) {
		t.Fatalf("Categories() = %v, want %v", got, want)
	}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("Categories()[%q] = %d, want %d (all: %v)", k, got[k], n, got)
		}
	}
}

func TestLoadDefaultsFallback(t *testing.T) {
	small := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("||ads.example^\n"))
	}))
	defer small.Close()
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer big.Close()
	listFallback[big.URL] = small.URL
	defer delete(listFallback, big.URL)

	b := NewBlocklist()
	b.LoadDefaults([]string{big.URL})
	if !b.Blocked("ads.example.") {
		t.Fatal("big list down: want the smaller one loaded instead")
	}
}

// A refresh where a list fails, or is cut off part way, keeps the lists as
// they were rather than drop that list's domains; a full load swaps in.
func TestReloadKeepsListsOnFailure(t *testing.T) {
	var mode string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "fail":
			http.Error(w, "down", http.StatusServiceUnavailable)
		case "cut":
			w.Header().Set("Content-Length", "1000")
			w.Write([]byte("new.example\n")) // then the connection closes early
		default:
			w.Write([]byte(mode + ".example\n"))
		}
	}))
	defer srv.Close()
	b := NewBlocklist()
	mode = "old"
	b.Reload([]string{srv.URL}, nil, nil, nil)
	for _, m := range []string{"fail", "cut"} {
		mode = m
		b.Reload([]string{srv.URL}, nil, nil, nil)
		if !b.Blocked("old.example") {
			t.Errorf("%s: a failed refresh dropped the list's domains", m)
		}
	}
	mode = "new"
	b.Reload([]string{srv.URL}, nil, nil, nil)
	if !b.Blocked("new.example") || b.Blocked("old.example") {
		t.Error("a full refresh didn't swap in the new list")
	}

	// With nothing loaded in full yet, a partial load is better than none.
	first := NewBlocklist()
	mode = "fail"
	first.Reload([]string{srv.URL}, nil, []DomainSource{{Name: "extra", Domains: []string{"extra.example"}}}, nil)
	if !first.Blocked("extra.example") {
		t.Error("a first load with a list failing didn't swap in the rest")
	}
}
