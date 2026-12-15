package main

import (
	"fmt"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/api"
)

// eventImpostor: something using a smart home device's MAC address says
// different things about itself on the network than the device did: likely
// someone posing as it to get around their limits. One per device per day.
const eventImpostor = "smart_home_impostor"

// reportImpostors records an event for each impostor not yet reported
// today.
func reportImpostors(prot *protection, imps []api.Impostor, now time.Time, loc *time.Location) {
	day := now.In(loc).Format(time.DateOnly)
	for _, im := range imps {
		title := deviceTitle(im.Name, im.MAC)
		prot.update(eventImpostor, func(e api.Event) bool {
			return e.From != nil && e.From.In(loc).Format(time.DateOnly) == day && len(e.Devices) == 1 && e.Devices[0] == title
		}, func(e *api.Event) {
			if e.From != nil {
				return
			}
			e.From = &now
			e.Devices = []string{title}
			e.Message = impostorMessage(title, im.How)
		})
	}
}

func impostorMessage(title, how string) string {
	return fmt.Sprintf("Something using %s's network address %s. Someone may be posing as it to get around FLTR's limits. "+
		"It can still only reach %s's usual sites. If you just reset or updated %s, open it in Devices and tap \"It's really this device\".",
		title, how, title, title)
}
