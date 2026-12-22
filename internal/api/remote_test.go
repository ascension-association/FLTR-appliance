package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	relayv2 "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"

	"github.com/ascension-association/FLTR-appliance/internal/remote"
	"github.com/ascension-association/FLTR-appliance/p2p"
)

// testRelay runs a relay on loopback, as FLTR's relays would.
func testRelay(t *testing.T) peer.AddrInfo {
	t.Helper()
	h, err := libp2p.New(append(p2p.HostOptions(),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/udp/0/quic-v1"),
		libp2p.ForceReachabilityPublic(),
	)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	if _, err := relayv2.New(h); err != nil {
		t.Fatal(err)
	}
	return peer.AddrInfo{ID: h.ID(), Addrs: h.Addrs()}
}

func testPhone(t *testing.T) host.Host {
	t.Helper()
	key, _, _ := crypto.GenerateEd25519Key(rand.Reader)
	h, err := libp2p.New(append(p2p.HostOptions(), libp2p.Identity(key), libp2p.ListenAddrStrings("/ip4/127.0.0.1/udp/0/quic-v1"))...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h
}

// awayClient is the app away from home: HTTPS to the appliance over a
// libp2p stream, checking the certificate's pin.
func awayClient(phone host.Host, relays []peer.AddrInfo, appliance peer.ID, pin string) *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := p2p.DialAPI(ctx, phone, relays, appliance)
			if err != nil {
				return nil, err
			}
			tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				leaf, err := x509.ParseCertificate(raw[0])
				if err != nil {
					return err
				}
				sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
				if "sha256/"+base64.StdEncoding.EncodeToString(sum[:]) != pin {
					return errors.New("pin mismatch")
				}
				return nil
			}})
			if err := tc.HandshakeContext(ctx); err != nil {
				c.Close()
				return nil, err
			}
			return tc, nil
		},
		DisableKeepAlives: true,
	}}
}

func TestRemoteAccess(t *testing.T) {
	if testing.Short() {
		t.Skip("starts libp2p hosts")
	}
	f := newFixture(t)
	relay := testRelay(t)
	var relayAddrs []string
	for _, a := range relay.Addrs {
		relayAddrs = append(relayAddrs, a.String()+"/p2p/"+relay.ID.String())
	}
	rh, err := remote.New(remote.Config{KeyPath: filepath.Join(f.dir, "api", "remote.key"), Relays: relayAddrs})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rh.Close() })
	f.srv.cfg.Remote = rh
	f.srv.ListenRemote()
	t.Cleanup(func() { f.srv.Close() })

	var st struct {
		Available bool          `json:"available"`
		PeerID    string        `json:"peer_id"`
		On        bool          `json:"on"`
		Reserved  int           `json:"reserved"`
		Phones    []RemotePhone `json:"phones"`
		Away      bool          `json:"away"`
	}
	if code := f.do("GET", "/api/v1/remote", "", &st); code != http.StatusOK || !st.Available || st.On || st.PeerID != rh.ID().String() || len(st.Phones) != 0 {
		t.Fatalf("GET /remote = %d %+v", code, st)
	}

	phone, stranger := testPhone(t), testPhone(t)
	if code := f.do("PUT", "/api/v1/remote/phones/"+phone.ID().String(), `{"name":"Mom's phone"}`, &st); code != http.StatusOK || !st.On || len(st.Phones) != 1 || st.Phones[0].Name != "Mom's phone" {
		t.Fatalf("PUT phone = %d %+v", code, st)
	}
	if code := f.do("PUT", "/api/v1/remote/phones/not-a-peer", "", nil); code != http.StatusBadRequest {
		t.Errorf("PUT bad peer ID = %d", code)
	}

	relays := []peer.AddrInfo{relay}
	c := awayClient(phone, relays, rh.ID(), f.srv.cfg.Credentials.Pin)
	get := func(c *http.Client, path, token string) (*http.Response, error) {
		req, _ := http.NewRequest("GET", "https://fltr"+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		return c.Do(req)
	}
	// Once the appliance holds a reservation on the relay, the phone gets through.
	var resp *http.Response
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if resp, err = get(c, "/api/v1/remote", f.token); err == nil || time.Now().After(deadline) {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	json.NewDecoder(resp.Body).Decode(&st)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !st.Away || !st.Phones[0].Connected {
		t.Errorf("away GET /remote = %d %+v", resp.StatusCode, st)
	}
	// The token is still needed, pairing stays on the home network, and
	// so does adding a phone.
	if resp, err := get(c, "/api/v1/status", "nope"); err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("away with a wrong token = %v %v", resp.StatusCode, err)
	}
	if resp, err := get(c, "/api/v1/pair", f.token); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("away GET /pair = %v %v", resp.StatusCode, err)
	}
	req, _ := http.NewRequest("PUT", "https://fltr/api/v1/remote/phones/"+stranger.ID().String(), nil)
	req.Header.Set("Authorization", "Bearer "+f.token)
	if resp, err := c.Do(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("away PUT phone = %v %v", resp.StatusCode, err)
	}

	// Another paired phone's token doesn't work over this phone's connection.
	_, other, _ := f.srv.apps.add("Dad's phone", f.now)
	if resp, err := get(c, "/api/v1/status", other); err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("away with another phone's token = %v %v", resp.StatusCode, err)
	}
	// Nor does the appliance's own token, which only pairs at home.
	if resp, err := get(c, "/api/v1/status", f.setup); err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("away with the appliance's token = %v %v", resp.StatusCode, err)
	}

	// A phone that isn't registered gets nowhere, even with the token.
	if _, err := get(awayClient(stranger, relays, rh.ID(), f.srv.cfg.Credentials.Pin), "/api/v1/status", f.token); err == nil {
		t.Error("an unregistered phone reached the API")
	}

	// Turned off: cut off at once, and the host stops with the last phone.
	if code := f.do("DELETE", "/api/v1/remote/phones/"+phone.ID().String(), "", &st); code != http.StatusOK || st.On || len(st.Phones) != 0 {
		t.Fatalf("DELETE phone = %d %+v", code, st)
	}
	if _, err := get(c, "/api/v1/status", f.token); err == nil {
		t.Error("reached the API after remote access was turned off")
	}

	// A new token (-unpair) drops the phones.
	f.do("PUT", "/api/v1/remote/phones/"+phone.ID().String(), "", nil)
	if got := newPhoneStore(filepath.Join(f.dir, "api"), f.setup).list(); len(got) != 1 {
		t.Errorf("phones kept = %+v", got)
	}
	if got := newPhoneStore(filepath.Join(f.dir, "api"), "another token").list(); len(got) != 0 {
		t.Errorf("phones kept after a new token = %+v", got)
	}

	// Removing the paired phone turns its remote access off too.
	if code := f.do("DELETE", "/api/v1/phones/"+f.phoneID, "", nil); code != http.StatusOK {
		t.Fatalf("DELETE /phones = %d", code)
	}
	if got := f.srv.phones.list(); len(got) != 0 {
		t.Errorf("remote access kept after removing the phone: %+v", got)
	}
}

// Turning remote access off cuts the phone off even if the appliance
// can't save it, but answers 500; the same DELETE again tries saving
// again.
func TestDeleteRemotePhoneSaveFails(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a libp2p host")
	}
	f := newFixture(t)
	rh, err := remote.New(remote.Config{KeyPath: filepath.Join(f.dir, "api", "remote.key")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rh.Close() })
	f.srv.cfg.Remote = rh

	phone := testPhone(t).ID().String()
	if code := f.do("PUT", "/api/v1/remote/phones/"+phone, "", nil); code != http.StatusOK {
		t.Fatalf("PUT phone = %d", code)
	}
	path := f.srv.phones.path
	f.srv.phones.path = filepath.Join(f.dir, "missing", "remote.json")
	if code := f.do("DELETE", "/api/v1/remote/phones/"+phone, "", nil); code != http.StatusInternalServerError {
		t.Fatalf("DELETE with a failing save = %d, want 500", code)
	}
	if ids := f.srv.phones.ids(); len(ids) != 0 {
		t.Errorf("phones let in = %v, want none", ids)
	}
	if code := f.do("DELETE", "/api/v1/remote/phones/"+phone, "", nil); code != http.StatusInternalServerError {
		t.Errorf("again, still failing = %d, want 500", code)
	}
	f.srv.phones.path = path
	if code := f.do("DELETE", "/api/v1/remote/phones/"+phone, "", nil); code != http.StatusOK {
		t.Errorf("again, saving = %d, want 200", code)
	}
	if got := newPhoneStore(filepath.Dir(path), f.setup).list(); len(got) != 0 {
		t.Errorf("remote phones on disk = %+v", got)
	}
	if code := f.do("DELETE", "/api/v1/remote/phones/"+phone, "", nil); code != http.StatusNotFound {
		t.Errorf("once saved = %d, want 404", code)
	}
}
