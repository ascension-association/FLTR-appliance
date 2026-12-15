package main

import (
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/api"
	"github.com/ascension-association/FLTR-appliance/internal/network"
)

func TestReportImpostors(t *testing.T) {
	now := time.Date(2026, 12, 14, 16, 0, 0, 0, time.UTC)
	prot := newProtection("", func() time.Time { return now })
	count := func() []api.Event {
		_, evs := prot.report()
		var out []api.Event
		for _, e := range evs {
			if e.Kind == eventImpostor {
				out = append(out, e)
			}
		}
		return out
	}
	imps := []api.Impostor{{MAC: "68:54:5a:54:01:23", Name: "Doorbell", How: "reports itself as Android, not Linux"}}
	reportImpostors(prot, imps, now, time.UTC)
	reportImpostors(prot, imps, now.Add(time.Minute), time.UTC) // once a day
	evs := count()
	if len(evs) != 1 || evs[0].Devices[0] != "Doorbell" || !strings.Contains(evs[0].Message, "Something using Doorbell's network address reports itself as Android") {
		t.Fatalf("events = %+v", evs)
	}
	// A shared device.
	if m := impostorMessage("TV", "calls itself Pixel-8, not BRAVIA", "Living_room_TV"); !strings.Contains(m, "It gets Living room TV's bedtime and limits") {
		t.Errorf("shared message = %q", m)
	}
	// Unnamed, and the next day.
	reportImpostors(prot, []api.Impostor{{MAC: "68:54:5a:54:01:24", How: "calls itself Pixel-8, not Cam"}}, now, time.UTC)
	reportImpostors(prot, imps, now.Add(24*time.Hour), time.UTC)
	if evs := count(); len(evs) != 3 || evs[1].Devices[0] != "68:54:5a:54:01:24" && evs[2].Devices[0] != "68:54:5a:54:01:24" {
		t.Errorf("events = %+v", evs)
	}
}

func TestBypassSmartHome(t *testing.T) {
	now := time.Date(2026, 12, 14, 16, 0, 0, 0, time.UTC)
	prot := newProtection("", func() time.Time { return now })
	w := newBypassWatch(prot, func() map[string]string {
		return map[string]string{"mac 68:54:5a:54:01:23": "Doorbell"}
	}, func(client string) (string, string) { return "", "mac 68:54:5a:54:01:23" })
	w.now = func() time.Time { return now }
	w.smart = func(device string) bool { return device == "mac 68:54:5a:54:01:23" }
	for _, e := range []string{"nordvpn.com", "protonvpn.com", "windscribe.com"} {
		w.observe(network.BlockEvent{Client: "192.168.1.30", Host: "api." + e, Entry: e, Category: "VPNs & proxies"})
	}
	_, evs := prot.report()
	if len(evs) == 0 || evs[len(evs)-1].Kind != eventBypass || !strings.Contains(evs[len(evs)-1].Message, "Doorbell, a smart home device, looked up VPN or proxy services") {
		t.Errorf("events = %+v", evs)
	}
}
