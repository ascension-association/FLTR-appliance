// Package blocklog appends blocked flows to a file as JSON Lines (one JSON
// object per line), rotating the file when it grows too large.
package blocklog

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Entry is one blocked flow.
type Entry struct {
	Time   time.Time `json:"time"`
	Proto  string    `json:"proto"` // "tcp" or "udp"
	Client string    `json:"client"`
	// ClientV4 is the device's IPv4 address when Client is its IPv6 one
	// and the appliance knows it: easier to read, and how parents know it.
	ClientV4   string `json:"client_v4,omitempty"`
	ClientPort uint16 `json:"client_port"`
	Server     string `json:"server"`
	ServerPort uint16 `json:"server_port"`
	MAC        string `json:"mac,omitempty"`
	Class      string `json:"class"` // nDPI classification, e.g. "TLS.YouTube"
	Host       string `json:"host,omitempty"`
	JA4        string `json:"ja4,omitempty"`
	Label      string `json:"client_label,omitempty"` // client software, from the labels file
	Rule       Rule   `json:"rule,omitzero"`          // missing for reason "blocklist"
	User       string `json:"user,omitempty"`
	// Reason is "rule" for a rule without allowance, "allowance_exhausted"
	// when the source's daily allowance was used up, "paused" while it is
	// paused, "blocklist" for a DNS lookup a domain list blocks, or
	// "allowed" for one a list blocks but a parent allowed: not a block,
	// kept for the record.
	Reason    string `json:"reason"`
	Allowance string `json:"allowance,omitempty"` // daily allowance, e.g. "2h"
	Mode      string `json:"mode,omitempty"`      // "queue" or "log"; missing for "blocklist"
	// For reason "blocklist": the list's name and what kind of thing it
	// blocks, e.g. "HaGeZi Gambling" and "Gambling", and the listed domain
	// that matched (Host itself or a parent).
	List     string `json:"list,omitempty"`
	Category string `json:"category,omitempty"`
	Entry    string `json:"entry,omitempty"`
	// For reason "change": what kind of setting changed (one of the
	// Change constants) and, in words, how. Client is the address of the
	// phone that changed it; Host the site, if any.
	Change string `json:"change,omitempty"`
	Detail string `json:"detail,omitempty"`
	// Sites, for a try while cut off (reasons "bedtime",
	// "allowance_exhausted" and "paused"): the sites the device looked up
	// then, most first; Host is the first. Empty if FLTR doesn't answer the
	// home's DNS.
	Sites []string `json:"sites,omitempty"`
	// Routine: a block nobody asked for, worth keeping but not telling a
	// parent about, such as a browser checking for encrypted DNS (see
	// IsRoutine). Set when the log is read, so older entries get it too.
	Routine bool `json:"routine,omitempty"`
	// ClientName is the name a parent gave the device in the app, if any.
	// Set when the log is read, so it's the name the device has now.
	ClientName string `json:"client_name,omitempty"`
}

// ReasonBedtime is Entry.Reason for a device that tried to go online during
// its user's bedtime (logged at most every 15 minutes per device).
const ReasonBedtime = "bedtime"

// ReasonAllowance and ReasonPaused are Entry.Reason for a connection blocked
// because its user's screen time is up, or they're paused. A device that
// tries to go online then gets no internet at all; its tries are logged with
// Class "Internet", at most every 15 minutes, as at bedtime.
const (
	ReasonAllowance = "allowance_exhausted"
	ReasonPaused    = "paused"
)

// ReasonChange is Entry.Reason for a change a parent made to what FLTR
// blocks: not a block, but kept in the same log so the change leaves a trace.
const ReasonChange = "change"

// Entry.Change values.
const (
	ChangeProtocols      = "protocols"        // what FLTR manages
	ChangeAllowAdded     = "allowlist_add"    // a site allowed for every device
	ChangeAllowRemoved   = "allowlist_remove" // taken back
	ChangeSiteAllowed    = "site_allowed"     // a device's site request allowed
	ChangeSiteDisallowed = "site_disallowed"  // an allowed site request taken back
	ChangeTimeZone       = "timezone"         // the appliance's timezone
	ChangeBedtime        = "bedtime"          // a user's bedtime
)

// ReasonBlocklist is Entry.Reason for a DNS lookup a domain list blocks.
const ReasonBlocklist = "blocklist"

// ReasonAllowed is Entry.Reason for a DNS lookup a domain list blocks that
// a parent allowed, so it went through.
const ReasonAllowed = "allowed"

// Rule is the policy rule that matched.
type Rule struct {
	Type  string `json:"type"` // "ip", "mac" or "ja4"
	Value string `json:"value"`
}

// Writer appends entries to a file. It is safe for concurrent use.
type Writer struct {
	mu      sync.Mutex
	path    string
	maxSize int64
	f       *os.File
	size    int64
}

// Open opens (creating it and its directory if needed) the log at path.
// When the file would grow beyond maxSize bytes it is renamed to path+".1",
// replacing any previous one, and a new file is started. maxSize <= 0 means
// no limit.
func Open(path string, maxSize int64) (*Writer, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	w := &Writer{path: path, maxSize: maxSize}
	if err := w.open(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *Writer) open() error {
	f, err := os.OpenFile(w.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	w.f, w.size = f, fi.Size()
	return nil
}

// Write appends e as one line.
func (w *Writer) Write(e Entry) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.maxSize > 0 && w.size > 0 && w.size+int64(len(line)) > w.maxSize {
		w.f.Close()
		if err := os.Rename(w.path, w.path+".1"); err != nil {
			return fmt.Errorf("rotating %s: %w", w.path, err)
		}
		if err := w.open(); err != nil {
			return err
		}
	}
	n, err := w.f.Write(line)
	w.size += int64(n)
	return err
}

// Close closes the file.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.f.Close()
}
