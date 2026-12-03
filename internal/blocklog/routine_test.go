package blocklog

import "testing"

func TestIsRoutine(t *testing.T) {
	for host, want := range map[string]bool{
		"dns.google":                 true,
		"chrome.cloudflare-dns.com":  true,
		"mozilla.cloudflare-dns.com": true,
		"use.opendns.com":            true,
		"dns.quad9.net.":             true,
		"DNS.Google":                 true,
		"nordvpn.com":                false, // a VPN: worth telling a parent
		"dns.nextdns.io":             false, // chosen by someone, not tried by default
		"phosphor-pa.googleapis.com": false,
		"notdns.google.example":      false,
	} {
		if got := IsRoutine(Entry{Reason: ReasonBlocklist, Host: host}); got != want {
			t.Errorf("%s: %v, want %v", host, got, want)
		}
	}
	if IsRoutine(Entry{Reason: ReasonChange, Host: "dns.google"}) {
		t.Error("only domain-list blocks are routine")
	}
}
