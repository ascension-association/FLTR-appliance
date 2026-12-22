// Package reset is FLTR's factory reset by button: hold the appliance's RST
// button while powering it on, and keep holding it until the power LED,
// after flashing fast, goes out. FLTR then forgets its paired apps,
// settings, allowance use and block log, and starts as a new appliance.
//
// The button counts only if it is already held when FLTR starts, so a
// press while the appliance is running does nothing. Letting go before the LED
// goes out cancels. The signal to let go is the LED off, not on: the
// board's power LED is on steadily for a moment at power-on.
package reset

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/atomicfile"
)

// Button is the reset button.
type Button interface {
	Held() (bool, error)
	Close() error
}

// LED is the light that shows the reset's progress. Its methods may fail
// silently: the reset works without a light.
type LED interface {
	Flash(on bool) // light it (on) or not, while flashing
	Off()          // the reset is happening: let go
	Restore()      // back to what it showed before
}

// Config says how long to hold, and what to do.
type Config struct {
	Button Button
	// FindLED returns the LED to show progress on, or nil. It is called
	// only once the button is seen held (finding it may change it).
	FindLED func() LED
	// Hold is how long the button must stay held after FLTR sees it.
	Hold time.Duration
	// Poll is how often the button is read, and half the LED's flash period.
	Poll time.Duration
	// Wipe does the reset.
	Wipe func() error
	// Show is how long the LED stays off for the reset, to be seen.
	Show  time.Duration
	Sleep func(context.Context, time.Duration) bool
	Logf  func(format string, args ...any)
}

// Run resets FLTR if the button was held when it started and stays held
// for c.Hold, flashing the LED meanwhile. It returns at once, with false,
// if the button isn't held.
func Run(ctx context.Context, c Config) (bool, error) {
	if held, err := c.Button.Held(); err != nil || !held {
		return false, nil
	}
	if c.Poll <= 0 {
		c.Poll = 100 * time.Millisecond
	}
	if c.Sleep == nil {
		c.Sleep = sleep
	}
	var led LED = noLED{}
	if c.FindLED != nil {
		if l := c.FindLED(); l != nil {
			led = l
			if d, ok := l.(interface{ String() string }); ok {
				logf(c, "reset: showing progress on LED %s", d)
			}
		}
	}
	defer led.Restore()
	logf(c, "reset: RST button held at start; keep holding %s to reset FLTR to factory settings", c.Hold)
	on := false
	for waited := time.Duration(0); waited < c.Hold; waited += c.Poll {
		on = !on
		led.Flash(on)
		if !c.Sleep(ctx, c.Poll) {
			return false, ctx.Err()
		}
		if held, err := c.Button.Held(); err != nil || !held {
			logf(c, "reset: RST button released early; not resetting")
			return false, nil
		}
	}
	led.Off()
	logf(c, "reset: resetting FLTR to factory settings")
	if err := c.Wipe(); err != nil {
		return false, err
	}
	c.Sleep(ctx, c.Show)
	return true, nil
}

// MarkerFile, in the app API's directory, records when the last reset
// happened, by the button or by an app (see Request).
const MarkerFile = "reset.json"

// Marker is MarkerFile's content. A reset happens as the appliance starts, often
// before its clock is set after a power cut, so Time may be unknown at
// first: it is filled in (see Settle) once the clock is past After, the
// last time the clock was known to be right before the reset.
type Marker struct {
	Time  time.Time `json:"time,omitzero"`
	After time.Time `json:"after,omitzero"`
}

// Wipe removes what FLTR keeps: everything in apiDir (the app token, TLS
// certificate, settings and allowed sites) except the -unpair marker, and
// the files in files (allowance state, block log and its rotation), then
// writes MarkerFile in apiDir. The clock is trusted only past after: now
// is recorded as the reset's time only then.
//
// An app's reset request (RequestFile) goes last, and only once all the
// rest is gone for good: if anything fails, it stays, and the next start
// tries again.
func Wipe(apiDir string, files []string, now, after time.Time) error {
	var errs []error
	ents, err := os.ReadDir(apiDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	for _, e := range ents {
		if e.Name() == "unpaired" || e.Name() == RequestFile {
			continue
		}
		if err := os.RemoveAll(filepath.Join(apiDir, e.Name())); err != nil {
			errs = append(errs, err)
		}
	}
	for _, f := range files {
		if f == "" {
			continue
		}
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if apiDir != "" {
		m := Marker{After: after.UTC()}
		if now.After(after) {
			m.Time = now.UTC()
		}
		if err := os.MkdirAll(apiDir, 0o700); err != nil {
			errs = append(errs, err)
		} else if err := writeMarker(apiDir, m); err != nil {
			errs = append(errs, err)
		}
	}
	// Make the removals durable too, in every directory they were made in.
	dirs := map[string]bool{apiDir: apiDir != ""}
	for _, f := range files {
		if f != "" {
			dirs[filepath.Dir(f)] = true
		}
	}
	for d, ok := range dirs {
		if !ok {
			continue
		}
		if err := atomicfile.SyncDir(d); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 || apiDir == "" {
		return errors.Join(errs...)
	}
	if err := os.Remove(filepath.Join(apiDir, RequestFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return atomicfile.SyncDir(apiDir)
}

// RequestFile, in the app API's directory, records that an app asked for
// a factory reset (POST /api/v1/reset): fltr wipes at its next start, as
// for the button. Wipe removes it once everything else is gone.
const RequestFile = "reset-requested"

// Request records in apiDir that an app asked for a factory reset, durably,
// so the reset happens at fltr's next start even after a power cut.
func Request(apiDir string) error {
	return atomicfile.Write(filepath.Join(apiDir, RequestFile), []byte("reset at next start\n"), 0o600)
}

// Requested reports whether an app asked for a factory reset (see Request)
// that hasn't happened yet.
func Requested(apiDir string) bool {
	_, err := os.Stat(filepath.Join(apiDir, RequestFile))
	return err == nil
}

func readMarker(apiDir string) (Marker, bool) {
	b, err := os.ReadFile(filepath.Join(apiDir, MarkerFile))
	var m Marker
	if err != nil || json.Unmarshal(b, &m) != nil {
		return Marker{}, false
	}
	return m, true
}

func writeMarker(apiDir string, m Marker) error {
	b, _ := json.Marshal(m)
	return atomicfile.Write(filepath.Join(apiDir, MarkerFile), append(b, '\n'), 0o600)
}

// LastReset returns when the last button reset happened, from apiDir, or
// the zero time if there was none or its time isn't known yet.
func LastReset(apiDir string) time.Time {
	m, _ := readMarker(apiDir)
	return m.Time
}

// Settle fills in the time of a reset whose time isn't known yet, once the
// clock (now) is past the marker's After: the reset happened ago before
// now. It returns the reset's time, or the zero time while it is still
// unknown (or there was no reset).
func Settle(apiDir string, now time.Time, ago time.Duration) time.Time {
	m, ok := readMarker(apiDir)
	if !ok || !m.Time.IsZero() {
		return m.Time
	}
	if !now.After(m.After) {
		return time.Time{}
	}
	m.Time = now.Add(-ago).UTC()
	if m.Time.Before(m.After) {
		m.Time = m.After
	}
	if err := writeMarker(apiDir, m); err != nil {
		return time.Time{}
	}
	return m.Time
}

func logf(c Config, format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

type noLED struct{}

func (noLED) Flash(bool) {}
func (noLED) Off()       {}
func (noLED) Restore()   {}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
