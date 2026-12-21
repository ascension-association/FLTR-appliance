package filter

import (
	"strings"
	"testing"
)

// The compact blocklist answers as the Blocklist does, given the same lists.
func TestCompactMatchesBlocklist(t *testing.T) {
	const ads = "||ads.example^\n||tracker.example^\n! comment\n"
	const adult = "0.0.0.0 adult.example\n0.0.0.0 both.example\n"
	const quietFirst = "both.example\n"
	const allows = "good.tracker.example\n"

	b := NewBlocklist()
	var cb CompactBuilder
	b.LoadReaderFrom(OISDBig, strings.NewReader(ads))
	cb.LoadReaderFrom(OISDBig, strings.NewReader(ads))
	// A quiet list first, then a noticeable one: the noticeable one is named.
	b.LoadReaderFrom(OISDSmall, strings.NewReader(quietFirst))
	cb.LoadReaderFrom(OISDSmall, strings.NewReader(quietFirst))
	b.LoadReaderFrom("https://nsfw.oisd.nl/", strings.NewReader(adult))
	cb.LoadReaderFrom("https://nsfw.oisd.nl/", strings.NewReader(adult))
	b.loadAllowReader(strings.NewReader(allows))
	cb.LoadAllowReader(strings.NewReader(allows))
	b.Allow("Allowed.Example.")
	cb.Allow("Allowed.Example.")
	b.AddFrom(SourceBuiltinBlock, "allowed.example")
	cb.AddFrom(SourceBuiltinBlock, "allowed.example")
	b.ForceBlockFrom(SourceForceBlock, "forced.good.tracker.example")
	cb.ForceBlockFrom(SourceForceBlock, "forced.good.tracker.example")
	c := cb.Build()

	if c.Len() != b.Len() {
		t.Errorf("Len = %d, want %d", c.Len(), b.Len())
	}
	for _, name := range []string{
		"ads.example", "x.y.ads.example.", "ADS.example", "tracker.example", "good.tracker.example",
		"a.good.tracker.example", "forced.good.tracker.example", "x.forced.good.tracker.example",
		"adult.example", "both.example", "allowed.example", "fine.example", "example", "", ".",
	} {
		src, entry, ok := b.Source(name)
		csrc, centry, cok := c.Source(name)
		if csrc != src || centry != entry || cok != ok {
			t.Errorf("Source(%q) = %q %q %v, want %q %q %v", name, csrc, centry, cok, src, entry, ok)
		}
		if c.Locked(name) != b.Locked(name) {
			t.Errorf("Locked(%q) = %v, want %v", name, c.Locked(name), b.Locked(name))
		}
	}
}
