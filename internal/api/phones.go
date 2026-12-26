package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/atomicfile"
)

// Admin phones (FLTR 0.6.0): each paired phone has its own token. The
// appliance's token (the one in the pairing QR code from fltr's log, or
// from POST /pair) only pairs a phone: POST /phones trades it, on the home
// network, for a token of the phone's own. A paired phone can invite
// another (POST /phones/invite): a code that pairs one phone, once, within
// inviteTTL. Removing a phone (DELETE /phones/{id}) cuts it off, at home
// and away, and leaves the others paired.

// ChangePhone is the activity log's change kind for pairing or removing an
// admin phone.
const ChangePhone = "phone"

// maxPhones bounds the paired phones.
const maxPhones = 16

// inviteTTL is how long an invitation code pairs a phone.
const inviteTTL = 10 * time.Minute

// maxInvites bounds the invitations waiting at once.
const maxInvites = 4

// seenEvery is how often a phone's last use is written down: often enough
// to tell an unused phone from one in use, not on every request.
const seenEvery = time.Hour

// Phone is a paired admin phone.
type Phone struct {
	ID       string    `json:"id"`
	Name     string    `json:"name,omitempty"`
	Added    time.Time `json:"added"`
	LastSeen time.Time `json:"last_seen,omitzero"`
	// MAC is the phone's address on the home network, as last seen there,
	// so the app can call it by its name in the Devices tab.
	MAC string `json:"mac,omitempty"`
	// This: the phone asking (GET /phones only).
	This bool `json:"this,omitempty"`
	// Remote: the phone has remote access on (GET /phones only).
	Remote bool `json:"remote,omitempty"`
	// Hash is the SHA-256 of the phone's token, hex; never sent.
	Hash string `json:"hash,omitempty"`
}

// phoneTokens keeps the paired phones in phones.json in the API directory,
// with a hash of the appliance's token: a new token (-unpair, a factory
// reset) unpairs every phone.
type phoneTokens struct {
	path, tokenHash string

	mu      sync.Mutex
	phones  []Phone
	invites map[string]time.Time // token hash → expiry
	unsaved bool                 // the last save failed: phones.json is out of date
}

type phoneTokensFile struct {
	TokenHash string  `json:"token_hash"`
	Phones    []Phone `json:"phones"`
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func newPhoneTokens(dir, token string) *phoneTokens {
	st := &phoneTokens{tokenHash: hashToken(token), invites: map[string]time.Time{}}
	if dir == "" {
		return st
	}
	st.path = filepath.Join(dir, "phones.json")
	b, err := os.ReadFile(st.path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("api: reading %s: %v", st.path, err)
		}
		return st
	}
	var f phoneTokensFile
	if err := json.Unmarshal(b, &f); err != nil {
		log.Printf("api: reading %s: %v", st.path, err)
		return st
	}
	if f.TokenHash != st.tokenHash {
		log.Printf("api: the token changed, so every phone must pair again")
		st.saveLocked() // logged; the old phones aren't loaded either way
		return st
	}
	st.phones = f.Phones
	return st
}

// saveLocked writes phones.json. A failure is logged and returned, and
// leaves the store marked unsaved until a later save succeeds: a removed
// phone is refused at once, but until then it would be back after a
// restart.
func (st *phoneTokens) saveLocked() error {
	if st.path == "" {
		return nil
	}
	b, _ := json.Marshal(phoneTokensFile{TokenHash: st.tokenHash, Phones: st.phones})
	err := atomicfile.Write(st.path, b, 0o600)
	st.unsaved = err != nil
	if err != nil {
		log.Printf("api: saving %s: %v", st.path, err)
	}
	return err
}

// retry saves again if the last save failed. It reports whether there was
// anything to save.
func (st *phoneTokens) retry() (bool, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.unsaved {
		return false, nil
	}
	return true, st.saveLocked()
}

func newSecret() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b) // 64 hex digits, as the appliance's token
}

// add pairs a phone and returns it with its token.
func (st *phoneTokens) add(name string, now time.Time) (Phone, string, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.phones) >= maxPhones {
		return Phone{}, "", errTooManyPhones
	}
	id := make([]byte, 8)
	rand.Read(id)
	token := newSecret()
	p := Phone{ID: hex.EncodeToString(id), Name: name, Added: now.UTC(), LastSeen: now.UTC(), Hash: hashToken(token)}
	st.phones = append(st.phones, p)
	if err := st.saveLocked(); err != nil {
		st.phones = st.phones[:len(st.phones)-1] // a pairing that wouldn't survive a restart
		return Phone{}, "", errNotSaved
	}
	return p, token, nil
}

var errNotSaved = errors.New("the appliance couldn't save the change; please try again")

var errTooManyPhones = errors.New("too many phones are paired; remove one first")

// lookup returns the ID of the phone whose token this is, noting its use.
func (st *phoneTokens) lookup(token string, now time.Time) (string, bool) {
	h := hashToken(token)
	st.mu.Lock()
	defer st.mu.Unlock()
	for i, p := range st.phones {
		if subtle.ConstantTimeCompare([]byte(p.Hash), []byte(h)) == 1 {
			if now.Sub(p.LastSeen) >= seenEvery {
				st.phones[i].LastSeen = now.UTC()
				st.saveLocked() // logged; only the last-seen time
			}
			return p.ID, true
		}
	}
	return "", false
}

// noteMAC records the phone's MAC address on the home network.
func (st *phoneTokens) noteMAC(id, mac string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	i := slices.IndexFunc(st.phones, func(p Phone) bool { return p.ID == id })
	if i < 0 || st.phones[i].MAC == mac {
		return
	}
	st.phones[i].MAC = mac
	st.saveLocked() // logged; only the MAC address
}

// remove unpairs a phone, returning it. The phone is refused from now on
// even if saving fails, which the error reports.
func (st *phoneTokens) remove(id string) (Phone, bool, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	i := slices.IndexFunc(st.phones, func(p Phone) bool { return p.ID == id })
	if i < 0 {
		return Phone{}, false, nil
	}
	p := st.phones[i]
	st.phones = slices.Delete(st.phones, i, i+1)
	return p, true, st.saveLocked()
}

func (st *phoneTokens) list() []Phone {
	st.mu.Lock()
	defer st.mu.Unlock()
	return slices.Clone(st.phones)
}

// invite returns a new invitation code.
func (st *phoneTokens) invite(now time.Time) (string, time.Time, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.expireLocked(now)
	if len(st.invites) >= maxInvites {
		return "", time.Time{}, errors.New("too many invitations are waiting; try again in a few minutes")
	}
	code := newSecret()
	exp := now.Add(inviteTTL).UTC()
	st.invites[hashToken(code)] = exp
	return code, exp, nil
}

func (st *phoneTokens) expireLocked(now time.Time) {
	for h, exp := range st.invites {
		if !now.Before(exp) {
			delete(st.invites, h)
		}
	}
}

// invited reports whether code is a waiting invitation.
func (st *phoneTokens) invited(code string, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.expireLocked(now)
	_, ok := st.invites[hashToken(code)]
	return ok
}

// useInvite spends an invitation, reporting whether it was still waiting.
func (st *phoneTokens) useInvite(code string, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.expireLocked(now)
	h := hashToken(code)
	if _, ok := st.invites[h]; !ok {
		return false
	}
	delete(st.invites, h)
	return true
}

// credential is what a request's token is.
type credential struct {
	// phone is the paired phone's ID; "" for the appliance's token or an
	// invitation, which only pair a phone.
	phone  string
	token  string
	invite bool
	// companion is a linked phone's ID, and linkUser whose phone a link
	// code links (see companions.go).
	companion string
	linkUser  string
}

// mayUse reports whether r is what a linked phone's key, or a link code, is
// for.
func (c credential) mayUse(r *http.Request) bool {
	path := "/api/v1/companion/sync"
	if c.linkUser != "" {
		path = "/api/v1/companion/link"
	}
	return r.Method == http.MethodPost && r.URL.Path == path
}

type credKey struct{}

func credOf(r *http.Request) credential {
	c, _ := r.Context().Value(credKey{}).(credential)
	return c
}

func withCred(r *http.Request, c credential) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), credKey{}, c))
}

// pairsOnly reports whether r is one a token that only pairs may make.
func pairsOnly(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Path == "/api/v1/phones"
}

// listPhones is GET /phones: the paired admin phones.
func (s *Server) listPhones(w http.ResponseWriter, r *http.Request) {
	me := credOf(r).phone
	remote := map[string]bool{}
	for _, p := range s.phones.list() {
		remote[p.App] = true
	}
	out := []Phone{}
	for _, p := range s.apps.list() {
		p.Hash = ""
		p.This = p.ID == me
		p.Remote = remote[p.ID]
		out = append(out, p)
	}
	writeJSON(w, http.StatusOK, out)
}

// postPhone is POST /phones, {"name": "..."} (optional), with the
// appliance's token or an invitation code: pairs this phone, on the home
// network, and returns its own token.
func (s *Server) postPhone(w http.ResponseWriter, r *http.Request) {
	c := credOf(r)
	if c.phone != "" {
		writeError(w, http.StatusConflict, "this phone is already paired")
		return
	}
	if remotePeer(r) != "" {
		writeError(w, http.StatusForbidden, "pair on the home network")
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := decode(r, &body); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(body.Name) > 64 {
		writeError(w, http.StatusBadRequest, "name too long (at most 64 bytes)")
		return
	}
	now := s.cfg.Now()
	if c.invite && !s.apps.useInvite(c.token, now) {
		writeError(w, http.StatusUnauthorized, "that pairing code has been used or has expired")
		return
	}
	p, token, err := s.apps.add(body.Name, now)
	if errors.Is(err, errNotSaved) {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	how := "the appliance's pairing code"
	if c.invite {
		how = "another phone's invitation"
	}
	s.notePhoneMAC(r, p.ID)
	log.Printf("app API: paired a phone (%s) at %s using %s", p.ID, clientIP(r), how)
	s.audit(r, ChangePhone, "", "paired "+phoneName(p))
	writeJSON(w, http.StatusCreated, map[string]string{"id": p.ID, "name": p.Name, "token": token})
}

// deletePhone is DELETE /phones/{id}: unpairs that phone, and turns its
// remote access off, cutting it off at once.
//
// The phone is refused at once even if the appliance can't save the
// change, but that answers 500, since the phone would be back after a
// restart; the same DELETE again then tries saving again.
func (s *Server) deletePhone(w http.ResponseWriter, r *http.Request) {
	p, ok, err := s.apps.remove(r.PathValue("id"))
	if !ok {
		if s.retrySaves(w) {
			s.listPhones(w, r)
		}
		return
	}
	err = errors.Join(err, s.dropRemoteFor(p.ID))
	s.audit(r, ChangePhone, "", "removed "+phoneName(p))
	if err != nil {
		writeError(w, http.StatusInternalServerError, errNotSaved.Error())
		return
	}
	s.listPhones(w, r)
}

// retrySaves, for a DELETE of a phone that's already gone, saves the
// phone stores again if an earlier save failed. It answers 404 if there
// was nothing to save, 500 if saving failed again, and otherwise reports
// that the caller should answer as for a removal.
func (s *Server) retrySaves(w http.ResponseWriter) bool {
	a, errA := s.apps.retry()
	b, errB := s.phones.retry()
	switch {
	case errA != nil || errB != nil:
		writeError(w, http.StatusInternalServerError, errNotSaved.Error())
		return false
	case !a && !b:
		writeError(w, http.StatusNotFound, "no such phone")
		return false
	}
	return true
}

// postInvite is POST /phones/invite: a code that pairs one more phone,
// once, within inviteTTL, for the pairing QR code one phone shows another.
func (s *Server) postInvite(w http.ResponseWriter, r *http.Request) {
	code, exp, err := s.apps.invite(s.cfg.Now())
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"token": code, "expires": exp})
}

// notePhoneMAC records the MAC address a paired phone's request came from
// on the home network.
func (s *Server) notePhoneMAC(r *http.Request, id string) {
	if mac := s.homeMAC(r); mac != "" {
		s.apps.noteMAC(id, mac)
	}
}

// homeMAC returns the MAC address a request came from on the home network,
// or "" if it's unknown or the request came from away.
func (s *Server) homeMAC(r *http.Request) string {
	if remotePeer(r) != "" {
		return ""
	}
	if mac := s.deviceMAC(clientIP(r)); mac != nil {
		return mac.String()
	}
	return ""
}

func phoneName(p Phone) string {
	if p.Name != "" {
		return p.Name
	}
	return "a phone (" + p.ID + ")"
}
