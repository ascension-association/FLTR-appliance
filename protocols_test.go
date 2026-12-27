package main

import (
	"strings"
	"testing"

	"github.com/ascension-association/FLTR-appliance/internal/api"
	"github.com/ascension-association/FLTR-appliance/internal/ndpi"
)

func TestResolveProtocols(t *testing.T) {
	mod, err := ndpi.New(ndpi.LicenseNotForProfit)
	if err != nil {
		t.Fatal(err)
	}
	defer mod.Close()
	id := func(name string) uint16 { i, _ := mod.ProtoID(name); return i }

	ids, err := resolveProtocols(mod, "instagram, Facebook,instagram")
	if err != nil || len(ids) != 2 || ids[0] != id("Instagram") || ids[1] != id("Facebook") {
		t.Errorf("names: got %v, %v; want [Instagram Facebook] deduplicated", ids, err)
	}

	ids, err = resolveProtocols(mod, "YouTube,category:socialnetwork")
	if err != nil {
		t.Fatal(err)
	}
	has := map[uint16]bool{}
	for _, i := range ids {
		has[i] = true
	}
	for _, name := range []string{"YouTube", "Instagram", "Facebook", "TikTok"} {
		if !has[id(name)] {
			t.Errorf("category:socialnetwork: %s missing from %d ids", name, len(ids))
		}
	}
	if has[id("WhatsApp")] {
		t.Error("category:socialnetwork includes WhatsApp (a Chat protocol)")
	}

	for _, bad := range []string{"NoSuchProtocol", "category:NoSuchCategory"} {
		if _, err := resolveProtocols(mod, bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

// TestDefaultProtocols: the default names only categories nDPI has, and
// covers what parents expect limited without opening the list.
func TestDefaultProtocols(t *testing.T) {
	mod, err := ndpi.New(ndpi.LicenseNotForProfit)
	if err != nil {
		t.Fatal(err)
	}
	defer mod.Close()
	ids, err := resolveProtocols(mod, defaultProtocols)
	if err != nil {
		t.Fatal(err)
	}
	has := map[uint16]bool{}
	for _, i := range ids {
		has[i] = true
	}
	for _, name := range []string{"YouTube", "YouTubeKids", "TikTok", "Instagram", "NetFlix", "EpicGames", "Roblox", "WhatsApp"} {
		if i, ok := mod.ProtoID(name); !ok || !has[i] {
			t.Errorf("default doesn't cover %s", name)
		}
	}
	// Of all nDPI knows, only calls don't count at first.
	none := api.NotCounted(protocolCatalog(mod), splitProtocols(defaultProtocols))
	for _, p := range mod.Protocols() {
		if want := p.Category == "VoIP"; none[strings.ToLower(p.Name)] != want {
			t.Errorf("%s (%s): left out of screen time %v, want %v", p.Name, p.Category, !want, want)
		}
	}
	// Calls stay out, so calling home doesn't use up screen time.
	for _, name := range []string{"WhatsAppCall", "SignalVoip", "TeamsCall"} {
		if i, ok := mod.ProtoID(name); !ok || has[i] {
			t.Errorf("default covers %s (or nDPI doesn't know it)", name)
		}
	}
}
