package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/atomicfile"
	"github.com/ascension-association/FLTR-appliance/internal/family"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// Linked phones: a person's phone with Roam Companion, which keeps the
// person's rules on the phone itself, wherever it is. A parent's app gets a
// link code for a person (POST /users/{name}/companions), Roam Companion
// trades it on the home network for a key of its own (POST
// /companion/link), and then asks for its rules (POST /companion/sync),
// signed with the family's key.
//
// A linked phone is not a parent's: its key works for syncing and nothing
// else, and using it neither lets the phone skip signing in nor keeps it
// online while the home is paused (see auth).
//
// Links outlive the appliance's token: unpairing the parents' phones must
// not free the family's linked ones. A factory reset ends them, with the
// family's key.

// ChangeCompanion is the activity log's change kind for linking, releasing
// or forgetting a phone with Roam Companion.
const ChangeCompanion = "companion"

// rulesPurpose is what a linked phone's rules are signed for.
const rulesPurpose = "fltr-companion-rules-v1"

const (
	// maxCompanions bounds the linked phones.
	maxCompanions = 16
	// syncHold is the longest a sync waits for the rules to change: less
	// than the server's 30-second write timeout.
	syncHold = 25 * time.Second
)

// syncCheck is how often a waiting sync looks whether the rules changed.
var syncCheck = time.Second

// Companion is a linked phone, as the API reports it.
type Companion struct {
	ID       string    `json:"id"`
	User     string    `json:"user"`
	Name     string    `json:"name,omitempty"`
	Linked   time.Time `json:"linked"`
	LastSeen time.Time `json:"last_seen"`
	// MAC is the phone's address on the home network, as last seen there,
	// for its name in the Devices tab.
	MAC string `json:"mac,omitempty"`
	// AppVersion, Protected and CanLock are what the phone last said: its
	// Roam Companion version, whether its lock and filter are on, and
	// whether Android lets it lock the phone, which ends with a release
	// (missing until it says).
	AppVersion string `json:"app_version,omitempty"`
	Protected  *bool  `json:"protected,omitempty"`
	CanLock    *bool  `json:"can_lock,omitempty"`
	// Releasing: a parent released it, and the phone hasn't confirmed yet.
	Releasing bool `json:"releasing,omitempty"`
}

// companionRecord is a linked phone as companions.json keeps it.
type companionRecord struct {
	Companion
	// Hash is the SHA-256 of the phone's key, hex.
	Hash string `json:"hash"`
	// Version is its rules' version, and Print the SHA-256 of the rules
	// that have it.
	Version int64  `json:"version,omitempty"`
	Print   string `json:"print,omitempty"`

	savedAt time.Time // when LastSeen was last written down
}

type linkCode struct {
	user    string
	expires time.Time
}

// companionStore keeps the linked phones in companions.json and the
// family's key in family.key, both in the API directory.
type companionStore struct {
	path, keyPath string

	mu     sync.Mutex
	phones []companionRecord
	codes  map[string]linkCode // hash of a link code → whose phone it links
	key    *family.Key         // nil until the first phone is linked
	// damaged is why the phones or the key can't be read: linking and
	// syncing fail rather than start over with a key no phone obeys.
	damaged error
	unsaved bool
	// waiting is each phone's sync in progress: a new one ends the last.
	waiting map[string]chan struct{}
}

type companionFile struct {
	Phones []companionRecord `json:"phones"`
}

func newCompanionStore(dir string) *companionStore {
	st := &companionStore{codes: map[string]linkCode{}, waiting: map[string]chan struct{}{}}
	if dir == "" {
		st.damaged = errors.New("no directory to keep them in")
		return st
	}
	st.path, st.keyPath = filepath.Join(dir, "companions.json"), filepath.Join(dir, "family.key")
	b, err := os.ReadFile(st.path)
	if err == nil {
		var f companionFile
		if err = json.Unmarshal(b, &f); err == nil {
			st.phones = f.Phones
		}
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		st.damaged = fmt.Errorf("%s: %w", st.path, err)
	} else if st.key, err = family.Load(st.keyPath); err != nil && len(st.phones) > 0 {
		st.damaged = fmt.Errorf("the family's key: %w", err)
	}
	if st.damaged != nil {
		log.Printf("api: linked phones can't sync: %v", st.damaged)
	}
	return st
}

func (st *companionStore) saveLocked() error {
	b, _ := json.Marshal(companionFile{st.phones})
	err := atomicfile.Write(st.path, b, 0o600)
	st.unsaved = err != nil
	if err != nil {
		log.Printf("api: saving %s: %v", st.path, err)
	}
	return err
}

func (st *companionStore) list() []Companion {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := []Companion{}
	for _, p := range st.phones {
		out = append(out, p.Companion)
	}
	return out
}

// of reports whether user has a linked phone.
func (st *companionStore) of(user string) bool {
	return slices.ContainsFunc(st.list(), func(c Companion) bool { return c.User == user })
}

func (st *companionStore) indexLocked(id string) int {
	return slices.IndexFunc(st.phones, func(p companionRecord) bool { return p.ID == id })
}

// lookup returns the ID of the linked phone whose key this is.
func (st *companionStore) lookup(token string) (string, bool) {
	h := []byte(hashToken(token))
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, p := range st.phones {
		if subtle.ConstantTimeCompare([]byte(p.Hash), h) == 1 {
			return p.ID, true
		}
	}
	return "", false
}

func (st *companionStore) expireLocked(now time.Time) {
	for h, c := range st.codes {
		if !now.Before(c.expires) {
			delete(st.codes, h)
		}
	}
}

// code returns a new code that links one phone to user, within inviteTTL.
func (st *companionStore) code(user string, now time.Time) (string, time.Time, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.expireLocked(now)
	if len(st.phones) >= maxCompanions {
		return "", time.Time{}, errTooManyCompanions
	}
	if len(st.codes) >= maxInvites {
		return "", time.Time{}, errors.New("too many link codes are waiting; try again in a few minutes")
	}
	code := newSecret()
	exp := now.Add(inviteTTL).UTC()
	st.codes[hashToken(code)] = linkCode{user, exp}
	return code, exp, nil
}

var (
	errTooManyCompanions = errors.New("too many phones are linked; release one first")
	errLinkCode          = errors.New("that link code has been used or has expired")
)

// codeFor returns whose phone a waiting link code links.
func (st *companionStore) codeFor(code string, now time.Time) (string, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.expireLocked(now)
	c, ok := st.codes[hashToken(code)]
	return c.user, ok
}

// link spends a link code: the phone is linked, and gets a key of its own.
// A code whose phone couldn't be saved still works. mac is its address on
// the home network, "" if unknown.
func (st *companionStore) link(code, name, version, mac string, now time.Time) (Companion, string, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.expireLocked(now)
	h := hashToken(code)
	c, ok := st.codes[h]
	switch {
	case !ok:
		return Companion{}, "", errLinkCode
	case len(st.phones) >= maxCompanions:
		return Companion{}, "", errTooManyCompanions
	case st.damaged != nil:
		return Companion{}, "", st.damaged
	}
	if st.key == nil {
		k, err := family.Create(st.keyPath)
		if err != nil {
			log.Printf("api: making the family's key: %v", err)
			return Companion{}, "", errNotSaved
		}
		st.key = k
	}
	token := newSecret()
	p := companionRecord{
		Companion: Companion{ID: newSecret()[:16], User: c.user, Name: name, Linked: now.UTC(), LastSeen: now.UTC(), MAC: mac, AppVersion: version},
		Hash:      hashToken(token),
	}
	st.phones = append(st.phones, p)
	if err := st.saveLocked(); err != nil {
		st.phones = st.phones[:len(st.phones)-1]
		return Companion{}, "", errNotSaved
	}
	delete(st.codes, h)
	return p.Companion, token, nil
}

// noteMAC records the phone's MAC address on the home network, which
// changes if it uses another random one there.
func (st *companionStore) noteMAC(id, mac string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	i := st.indexLocked(id)
	if i < 0 || mac == "" || st.phones[i].MAC == mac {
		return
	}
	st.phones[i].MAC = mac
	st.saveLocked() // logged; only the MAC address
}

// checkIn records that a phone synced, and what it said about itself.
func (st *companionStore) checkIn(id, version string, protected, canLock *bool, now time.Time) (Companion, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	i := st.indexLocked(id)
	if i < 0 {
		return Companion{}, false
	}
	p := &st.phones[i]
	save := now.Sub(p.savedAt) >= seenEvery
	if version != "" && version != p.AppVersion {
		p.AppVersion, save = version, true
	}
	if protected != nil && (p.Protected == nil || *p.Protected != *protected) {
		p.Protected, save = protected, true
	}
	if canLock != nil && (p.CanLock == nil || *p.CanLock != *canLock) {
		p.CanLock, save = canLock, true
	}
	p.LastSeen = now.UTC()
	if save {
		st.saveLocked() // logged; only what the phone said
		p.savedAt = p.LastSeen
	}
	return p.Companion, true
}

// remove forgets a phone, returning it: its key stops working at once,
// even if saving fails, which the error reports.
func (st *companionStore) remove(id string) (Companion, bool, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	i := st.indexLocked(id)
	if i < 0 {
		return Companion{}, false, nil
	}
	c := st.phones[i].Companion
	st.phones = slices.Delete(st.phones, i, i+1)
	return c, true, st.saveLocked()
}

// release marks a phone released, for its next rules to say so.
func (st *companionStore) release(id string) (c Companion, found, changed bool, err error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	i := st.indexLocked(id)
	if i < 0 {
		return Companion{}, false, false, nil
	}
	p := &st.phones[i]
	if p.Releasing {
		if st.unsaved {
			err = st.saveLocked()
		}
		return p.Companion, true, false, err
	}
	p.Releasing = true
	if err := st.saveLocked(); err != nil {
		p.Releasing = false
		return Companion{}, true, false, err
	}
	return p.Companion, true, true, nil
}

// sign completes a phone's rules with their version and signs them. Rules
// that differ from the last get a higher version, past the clock's
// milliseconds too, so one that was never saved isn't used twice.
func (st *companionStore) sign(r CompanionRules, now time.Time) (int64, family.Signed, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	i := st.indexLocked(r.Phone)
	if i < 0 {
		return 0, family.Signed{}, errors.New("no such phone")
	}
	if st.damaged != nil {
		return 0, family.Signed{}, st.damaged
	}
	same := r
	same.Version, same.Issued, same.UsedSeconds = 0, time.Time{}, 0
	b, err := json.Marshal(same)
	if err != nil {
		return 0, family.Signed{}, err
	}
	sum := sha256.Sum256(b)
	p := &st.phones[i]
	if print := hex.EncodeToString(sum[:]); print != p.Print {
		p.Print, p.Version = print, max(p.Version+1, now.UnixMilli())
		st.saveLocked() // logged; see above
	}
	r.Version, r.Issued = p.Version, now.UTC()
	if b, err = json.Marshal(r); err != nil {
		return 0, family.Signed{}, err
	}
	m, err := st.key.Sign(rulesPurpose, b)
	return r.Version, m, err
}

// wait registers a sync for a phone, ending the one before it. Its channel
// closes when another replaces it; done unregisters it.
func (st *companionStore) wait(id string) (replaced <-chan struct{}, done func()) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if c, ok := st.waiting[id]; ok {
		close(c)
	}
	c := make(chan struct{})
	st.waiting[id] = c
	return c, func() {
		st.mu.Lock()
		defer st.mu.Unlock()
		if st.waiting[id] == c {
			delete(st.waiting, id)
		}
	}
}

// CompanionRules are what a linked phone enforces by itself.
type CompanionRules struct {
	// Phone is the linked phone they're for: another must refuse them.
	Phone string `json:"phone"`
	// Version goes up when the rules change. A phone refuses a lower one
	// than it has, and the same one issued earlier.
	Version int64     `json:"version"`
	Issued  time.Time `json:"issued"`
	// Release: a parent released the phone. Nothing else counts then.
	Release bool   `json:"release,omitempty"`
	User    string `json:"user"`
	// TimeZone is the appliance's, for Bedtime.
	TimeZone string `json:"timezone"`
	// DayStart and DayEnd are the screen time day the numbers are for.
	DayStart time.Time `json:"day_start"`
	DayEnd   time.Time `json:"day_end"`
	// AllowanceSeconds is today's, AllowanceDays each weekday's when they
	// differ, for a phone that hasn't synced since the day ended.
	AllowanceSeconds int64            `json:"allowance_seconds"`
	AllowanceDays    map[string]int64 `json:"allowance_days,omitempty"`
	ExtraSeconds     int64            `json:"extra_seconds"`
	// UsedSeconds, today's use, changes all the time without a new version.
	UsedSeconds int64             `json:"used_seconds"`
	Paused      bool              `json:"paused"`
	Bedtime     *settings.Bedtime `json:"bedtime,omitempty"`
	HomePause   *settings.Pause   `json:"home_pause,omitempty"`
	// Allow lists the sites a parent allowed on every device.
	Allow []string `json:"allow"`
	// OISDSmall: block ads and trackers with the smaller list.
	OISDSmall bool `json:"oisd_small,omitempty"`
}

// companionRules builds a linked phone's rules, all but their version. ok
// is false if its person is gone.
func (s *Server) companionRules(c Companion, now time.Time) (r CompanionRules, ok bool, err error) {
	set, err := settings.Load(s.cfg.SettingsPath)
	if err != nil {
		return r, false, err
	}
	r = CompanionRules{Phone: c.ID, Release: c.Releasing, User: c.User, TimeZone: s.loc().String(), Allow: []string{}}
	u, ok, err := s.user(c.User)
	if err != nil {
		return r, false, err
	}
	if !ok {
		return r, c.Releasing, nil // a release needs nobody's rules
	}
	r.DayStart, r.DayEnd = s.cfg.Tracker.Day(now)
	r.DayStart, r.DayEnd = r.DayStart.UTC(), r.DayEnd.UTC()
	r.AllowanceSeconds, r.AllowanceDays = u.AllowanceSeconds, u.AllowanceDays
	r.ExtraSeconds, r.UsedSeconds, r.Paused, r.Bedtime = u.ExtraSeconds, u.UsedSeconds, u.Paused, u.Bedtime
	if p, on := set.Paused(now); on {
		r.HomePause = &p
	}
	r.Allow, r.OISDSmall = orEmpty(set.Allow), set.OISDSmall
	return r, true, nil
}

// signedRules builds and signs a linked phone's rules now, or answers why
// it can't.
func (s *Server) signedRules(w http.ResponseWriter, c Companion) (int64, family.Signed, bool) {
	now := s.cfg.Now()
	r, ok, err := s.companionRules(c, now)
	if err == nil && !ok {
		writeError(w, http.StatusConflict, "no user "+strconv.Quote(c.User))
		return 0, family.Signed{}, false
	}
	var v int64
	var m family.Signed
	if err == nil {
		v, m, err = s.companions.sign(r, now)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return 0, family.Signed{}, false
	}
	return v, m, true
}

// listCompanions is GET /companions: the linked phones.
func (s *Server) listCompanions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.companions.list())
}

// postCompanionCode is POST /users/{name}/companions: a code that links one
// phone to that person, once, within inviteTTL.
func (s *Server) postCompanionCode(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok, err := s.user(name); err != nil || !ok {
		s.respondUser(w, name)
		return
	}
	code, exp, err := s.companions.code(name, s.cfg.Now())
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"token": code, "expires": exp})
}

// deleteCompanion is DELETE /companions/{id}: releases the phone, which
// stays listed until it confirms. With ?forget=true the appliance forgets
// it now, for one that's lost or was reset: a phone still locked then needs
// its recovery code.
func (s *Server) deleteCompanion(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if r.URL.Query().Get("forget") == "true" {
		c, ok, err := s.companions.remove(id)
		if !ok {
			writeError(w, http.StatusNotFound, "no such phone")
			return
		}
		s.audit(r, ChangeCompanion, "", "forgot "+companionName(c)+" without releasing it")
		if err != nil {
			writeError(w, http.StatusInternalServerError, errNotSaved.Error())
			return
		}
		s.listCompanions(w, r)
		return
	}
	c, found, changed, err := s.companions.release(id)
	switch {
	case !found:
		writeError(w, http.StatusNotFound, "no such phone")
	case err != nil:
		writeError(w, http.StatusInternalServerError, errNotSaved.Error())
	default:
		if changed {
			s.audit(r, ChangeCompanion, "", "released "+companionName(c))
		}
		s.listCompanions(w, r)
	}
}

// postLink is POST /companion/link, with a link code: links this phone, on
// the home network, and returns its key, the family's public key and its
// first rules.
func (s *Server) postLink(w http.ResponseWriter, r *http.Request) {
	c := credOf(r)
	if c.linkUser == "" {
		writeError(w, http.StatusForbidden, "that needs a link code")
		return
	}
	var body struct {
		Name       string `json:"name"`
		AppVersion string `json:"app_version"`
	}
	if err := decodeLoose(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(body.Name) > 64 || len(body.AppVersion) > 32 {
		writeError(w, http.StatusBadRequest, "name (at most 64 bytes) or app_version (at most 32) too long")
		return
	}
	if _, ok, err := s.user(c.linkUser); err != nil || !ok {
		s.respondUser(w, c.linkUser)
		return
	}
	p, token, err := s.companions.link(c.token, body.Name, body.AppVersion, s.homeMAC(r), s.cfg.Now())
	switch {
	case errors.Is(err, errLinkCode):
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	case errors.Is(err, errTooManyCompanions):
		writeError(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, ChangeCompanion, "", "linked "+companionName(p))
	_, rules, ok := s.signedRules(w, p)
	if !ok {
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": p.ID, "user": p.User, "token": token, "family_key": s.companions.public(), "rules": rules,
	})
}

func (st *companionStore) public() string {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.key.Public()
}

// postSync is POST /companion/sync, with a linked phone's key: records its
// check-in and answers its signed rules, as soon as they're newer than the
// version it has, or after wait_seconds.
func (s *Server) postSync(w http.ResponseWriter, r *http.Request) {
	id := credOf(r).companion
	if id == "" {
		writeError(w, http.StatusForbidden, "that needs a linked phone's key")
		return
	}
	var body struct {
		Version     int64  `json:"version"`
		WaitSeconds int    `json:"wait_seconds"`
		AppVersion  string `json:"app_version"`
		Protected   *bool  `json:"protected"`
		CanLock     *bool  `json:"can_lock"`
		Released    bool   `json:"released"`
	}
	if err := decodeLoose(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(body.AppVersion) > 32 || body.WaitSeconds < 0 {
		writeError(w, http.StatusBadRequest, "app_version (at most 32 bytes) or wait_seconds out of range")
		return
	}
	if body.Released {
		s.companionReleased(w, r, id)
		return
	}
	s.companions.noteMAC(id, s.homeMAC(r))
	replaced, done := s.companions.wait(id)
	defer done()
	timeout := time.NewTimer(min(time.Duration(min(body.WaitSeconds, 60))*time.Second, syncHold))
	defer timeout.Stop()
	check := time.NewTicker(syncCheck)
	defer check.Stop()
	for last := body.WaitSeconds == 0; ; {
		c, ok := s.companions.checkIn(id, body.AppVersion, body.Protected, body.CanLock, s.cfg.Now())
		if !ok {
			writeError(w, http.StatusUnauthorized, "this phone is no longer linked")
			return
		}
		v, rules, ok := s.signedRules(w, c)
		if !ok {
			return
		}
		if last || v > body.Version {
			writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
			return
		}
		select {
		case <-check.C:
		case <-timeout.C:
			last = true
		case <-replaced:
			last = true
		case <-s.closing:
			last = true
		case <-r.Context().Done():
			return
		}
	}
}

// companionReleased forgets a phone that says it's released: by a parent,
// or on the phone with its recovery code, which the activity log tells
// apart.
func (s *Server) companionReleased(w http.ResponseWriter, r *http.Request, id string) {
	c, ok, err := s.companions.remove(id)
	if !ok {
		writeError(w, http.StatusUnauthorized, "this phone is no longer linked")
		return
	}
	if c.Releasing {
		s.audit(r, ChangeCompanion, "", companionName(c)+" confirmed its release")
	} else {
		s.audit(r, ChangeCompanion, "", companionName(c)+" was released on the phone itself")
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, errNotSaved.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"released": true})
}

// decodeLoose is decode, but takes an empty body and ignores fields it
// doesn't know: a phone may have a newer Roam Companion than the appliance
// has FLTR.
func decodeLoose(r *http.Request, v any) error {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func companionName(c Companion) string {
	if c.Name != "" {
		return c.Name + ", " + c.User + "'s phone with Roam Companion"
	}
	return c.User + "'s phone with Roam Companion"
}
