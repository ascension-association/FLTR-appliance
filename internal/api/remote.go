package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/ascension-association/FLTR-appliance/internal/atomicfile"
	"github.com/ascension-association/FLTR-appliance/p2p"
)

// Remote access (FLTR 0.5.0): a phone registered on the home network (PUT
// /remote/phones/{peer_id}) reaches the API away from home over libp2p,
// through FLTR's relays (see internal/remote). Its requests carry its own
// token (see phones.go), over the same pinned TLS, and may do what the app
// does at home, except pairing and adding phones. The token works only
// over the connection of the phone that registered the peer ID.

// ChangeRemotePhone is the activity log's change kind for adding or
// removing a phone's remote access.
const ChangeRemotePhone = "remote_phone"

// maxRemotePhones bounds the phones with remote access.
const maxRemotePhones = 16

// RemotePhone is a phone that may reach the API away from home.
type RemotePhone struct {
	PeerID string `json:"peer_id"`
	Name   string `json:"name,omitempty"`
	// App is the paired phone (see phones.go) that turned it on: only that
	// phone's token works over this peer's connection.
	App   string    `json:"app,omitempty"`
	Added time.Time `json:"added"`
	// Connected: reaching the appliance now (GET /remote only).
	Connected bool `json:"connected,omitempty"`
}

// phoneStore keeps the phones in remote.json in the API directory, with a
// hash of the token they were added under: a new token (-unpair) drops
// them, as it does every paired app.
type phoneStore struct {
	path, tokenHash string

	mu      sync.Mutex
	phones  []RemotePhone
	unsaved bool // the last save failed: remote.json is out of date
}

type phoneFile struct {
	TokenHash string        `json:"token_hash"`
	Phones    []RemotePhone `json:"phones"`
}

func newPhoneStore(dir, token string) *phoneStore {
	sum := sha256.Sum256([]byte(token))
	st := &phoneStore{tokenHash: hex.EncodeToString(sum[:])}
	if dir == "" {
		return st
	}
	st.path = filepath.Join(dir, "remote.json")
	b, err := os.ReadFile(st.path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("api: reading %s: %v", st.path, err)
		}
		return st
	}
	var f phoneFile
	if err := json.Unmarshal(b, &f); err != nil {
		log.Printf("api: reading %s: %v", st.path, err)
		return st
	}
	if f.TokenHash != st.tokenHash {
		log.Printf("api: the token changed, so no phone has remote access until it's turned on again")
		st.saveLocked() // logged; the old phones aren't loaded either way
		return st
	}
	for _, p := range f.Phones {
		if p.App != "" {
			st.phones = append(st.phones, p)
		}
	}
	if len(st.phones) < len(f.Phones) {
		log.Printf("api: phones now pair with tokens of their own, so remote access is off until each phone turns it on again")
		st.saveLocked() // logged; the dropped phones aren't loaded either way
	}
	return st
}

// ownedBy reports whether the phone with this peer ID was registered by
// the paired phone app.
func (st *phoneStore) ownedBy(id peer.ID, app string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return slices.ContainsFunc(st.phones, func(p RemotePhone) bool { return p.PeerID == id.String() && p.App == app })
}

// dropRemoteFor turns remote access off for a paired phone that was
// removed, and cuts its connection, even if saving that fails.
func (s *Server) dropRemoteFor(app string) error {
	st := s.phones
	st.mu.Lock()
	n := len(st.phones)
	st.phones = slices.DeleteFunc(st.phones, func(p RemotePhone) bool { return p.App == app })
	changed := len(st.phones) != n
	var err error
	if changed {
		err = st.saveLocked()
	}
	st.mu.Unlock()
	if changed && s.cfg.Remote != nil {
		s.cfg.Remote.SetPhones(st.ids())
	}
	return err
}

// saveLocked writes remote.json. A failure is logged and returned, and
// leaves the store marked unsaved until a later save succeeds: a removed
// peer is cut off at once, but until then it would be back after a
// restart.
func (st *phoneStore) saveLocked() error {
	if st.path == "" {
		return nil
	}
	b, _ := json.Marshal(phoneFile{TokenHash: st.tokenHash, Phones: st.phones})
	err := atomicfile.Write(st.path, b, 0o600)
	st.unsaved = err != nil
	if err != nil {
		log.Printf("api: saving %s: %v", st.path, err)
	}
	return err
}

// retry saves again if the last save failed. It reports whether there was
// anything to save.
func (st *phoneStore) retry() (bool, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.unsaved {
		return false, nil
	}
	return true, st.saveLocked()
}

func (st *phoneStore) list() []RemotePhone {
	st.mu.Lock()
	defer st.mu.Unlock()
	return slices.Clone(st.phones)
}

func (st *phoneStore) ids() []peer.ID {
	var out []peer.ID
	for _, p := range st.list() {
		if id, err := peer.Decode(p.PeerID); err == nil {
			out = append(out, id)
		}
	}
	return out
}

type remoteKey struct{}

// remotePeer is the phone that sent r away from home, or "" for a request
// on the home network.
func remotePeer(r *http.Request) peer.ID {
	id, _ := r.Context().Value(remoteKey{}).(peer.ID)
	return id
}

// ListenRemote serves the API to registered phones' streams, if remote
// access is set up (Config.Remote), and tells the host which phones may
// connect.
func (s *Server) ListenRemote() {
	if s.cfg.Remote == nil {
		return
	}
	hs := s.newHTTPServer(s.remoteHandler)
	hs.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		id, _ := peer.Decode(c.RemoteAddr().String())
		return context.WithValue(ctx, remoteKey{}, id)
	}
	s.servers = append(s.servers, hs)
	ln := s.cfg.Remote.Listener()
	go func() {
		if err := hs.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			log.Printf("api remote: %v", err)
		}
	}()
	s.cfg.Remote.SetPhones(s.phones.ids())
}

// remoteOnly serves requests from phones away from home: never pairing.
func (s *Server) remoteOnly(authed http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if remotePeer(r) == "" {
			writeError(w, http.StatusForbidden, "not a registered phone")
			return
		}
		if r.URL.Path == "/api/v1/pair" {
			writeError(w, http.StatusForbidden, "pair on the home network")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		w.Header().Set("Cache-Control", "no-store")
		authed.ServeHTTP(w, r)
	})
}

// getRemote is GET /remote: whether this appliance offers remote access,
// its peer ID (what phones dial), the relays it's reachable through, and
// the phones that have it on.
func (s *Server) getRemote(w http.ResponseWriter, r *http.Request) {
	out := struct {
		Available bool          `json:"available"`
		PeerID    string        `json:"peer_id,omitempty"`
		Relays    string        `json:"relays,omitempty"`
		On        bool          `json:"on"`
		Reserved  int           `json:"reserved"`
		RelayN    int           `json:"relay_count"`
		Phones    []RemotePhone `json:"phones"`
		Away      bool          `json:"away"`
	}{Phones: []RemotePhone{}, Away: remotePeer(r) != ""}
	if s.cfg.Remote != nil {
		st := s.cfg.Remote.Status()
		out.Available, out.PeerID, out.Relays = true, s.cfg.Remote.ID().String(), p2p.Relays
		out.On, out.Reserved, out.RelayN = st.On, st.Reserved, st.Relays
		for _, p := range s.phones.list() {
			id, _ := peer.Decode(p.PeerID)
			p.Connected = slices.Contains(st.Connected, id)
			out.Phones = append(out.Phones, p)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// putRemotePhone is PUT /remote/phones/{peer_id}, {"name": "..."}
// (optional): the phone with this libp2p peer ID may reach the API away
// from home. Only on the home network.
func (s *Server) putRemotePhone(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Remote == nil {
		writeError(w, http.StatusNotFound, "remote access isn't available on this appliance")
		return
	}
	if remotePeer(r) != "" {
		writeError(w, http.StatusForbidden, "turn remote access on for a phone on the home network")
		return
	}
	id, err := peer.Decode(r.PathValue("peer_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "not a libp2p peer ID")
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
	app := credOf(r).phone
	st := s.phones
	st.mu.Lock()
	// One peer ID per paired phone: a phone that made a new key replaces its old one.
	st.phones = slices.DeleteFunc(st.phones, func(p RemotePhone) bool { return p.App == app && p.PeerID != id.String() })
	i := slices.IndexFunc(st.phones, func(p RemotePhone) bool { return p.PeerID == id.String() })
	switch {
	case i >= 0 && st.phones[i].App != app:
		st.mu.Unlock()
		writeError(w, http.StatusConflict, "another phone has remote access with that key")
		return
	case i >= 0:
		st.phones[i].Name = body.Name
	case len(st.phones) >= maxRemotePhones:
		st.mu.Unlock()
		writeError(w, http.StatusConflict, "too many phones have remote access; turn it off on one first")
		return
	default:
		st.phones = append(st.phones, RemotePhone{PeerID: id.String(), Name: body.Name, App: app, Added: s.cfg.Now().UTC()})
	}
	err = st.saveLocked()
	st.mu.Unlock()
	s.cfg.Remote.SetPhones(st.ids()) // a replaced key is cut off even if saving failed
	if i < 0 {
		s.audit(r, ChangeRemotePhone, "", "turned on remote access for "+phoneLabel(body.Name, id))
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, errNotSaved.Error())
		return
	}
	s.getRemote(w, r)
}

// deleteRemotePhone is DELETE /remote/phones/{peer_id}: that phone no
// longer reaches the API away from home, and is cut off at once.
func (s *Server) deleteRemotePhone(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Remote == nil {
		writeError(w, http.StatusNotFound, "remote access isn't available on this appliance")
		return
	}
	id, err := peer.Decode(r.PathValue("peer_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "not a libp2p peer ID")
		return
	}
	st := s.phones
	st.mu.Lock()
	i := slices.IndexFunc(st.phones, func(p RemotePhone) bool { return p.PeerID == id.String() })
	var name string
	if i >= 0 {
		name = st.phones[i].Name
		st.phones = slices.Delete(st.phones, i, i+1)
		err = st.saveLocked()
	}
	st.mu.Unlock()
	if i < 0 {
		// Already gone: if saving its removal failed before, try again.
		switch again, err := st.retry(); {
		case err != nil:
			writeError(w, http.StatusInternalServerError, errNotSaved.Error())
		case again:
			s.getRemote(w, r)
		default:
			writeError(w, http.StatusNotFound, "that phone doesn't have remote access")
		}
		return
	}
	s.cfg.Remote.SetPhones(st.ids()) // cut off even if saving failed
	s.audit(r, ChangeRemotePhone, "", "turned off remote access for "+phoneLabel(name, id))
	if err != nil {
		writeError(w, http.StatusInternalServerError, errNotSaved.Error())
		return
	}
	s.getRemote(w, r)
}

func phoneLabel(name string, id peer.ID) string {
	if name != "" {
		return name
	}
	s := id.String()
	return "a phone (…" + s[max(0, len(s)-8):] + ")"
}
