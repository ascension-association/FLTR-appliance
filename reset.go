package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/reset"
)

// resetHold is how long the RST button must stay held after fltr starts.
const resetHold = 5 * time.Second

// clockFloor is a time the clock is surely past once it is set: this
// release's date. A reset's time is recorded only past it, and past the
// last heartbeat before the reset.
var clockFloor = time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)

// factoryReset wipes what fltr keeps if the RST button is held as it starts
// (see package reset), and returns when it did (with a monotonic reading),
// or the zero time. It returns at once when there is no button or it isn't
// held, so it costs nothing at a normal start.
//
// failed reports that the wipe itself failed, leaving some of it behind.
func factoryReset(apiDir string, files []string) (at time.Time, failed bool) {
	btn, err := reset.FindButton()
	if err != nil {
		return time.Time{}, false // not an R76S, or no host /dev
	}
	defer btn.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	did, err := reset.Run(ctx, reset.Config{
		Button:  btn,
		FindLED: reset.FindLED,
		Hold:    resetHold,
		Show:    4 * time.Second,
		Wipe: func() error {
			at = time.Now()
			err := reset.Wipe(apiDir, files, at, lastGoodTime(apiDir))
			failed = err != nil
			return err
		},
		Logf: log.Printf,
	})
	switch {
	case err != nil:
		log.Printf("reset: %v", err)
	case did:
		log.Printf("reset: FLTR is back to factory settings: no apps are paired, and the first app to tap \"Find my FLTR appliance\" pairs")
		return at, false
	}
	return time.Time{}, failed
}

// lastGoodTime is the latest time the clock was known to be right: the
// heartbeat network protection's events keep in apiDir (see protection),
// or clockFloor.
func lastGoodTime(apiDir string) time.Time {
	t := clockFloor
	if b, err := os.ReadFile(filepath.Join(apiDir, "alive")); err == nil {
		if h, err := time.Parse(time.RFC3339, strings.TrimSpace(string(b))); err == nil && h.After(t) {
			t = h
		}
	}
	return t
}
