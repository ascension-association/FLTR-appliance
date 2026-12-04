package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
)

// testCA issues certificates like Let's Encrypt would, for pageCert tests.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

// issue returns a PEM certificate for name, valid from notBefore for 90
// days, and its PEM key.
func (ca *testCA) issue(t *testing.T, name string, notBefore time.Time) (crt, key []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(notBefore.UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    notBefore,
		NotAfter:     notBefore.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &k.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
}

// published serves the files .github/workflows/page-cert.yml publishes.
type published struct {
	mu    sync.Mutex
	files map[string][]byte
	gets  map[string]int
}

func (p *published) set(t *testing.T, to age.Recipient, crt, key []byte) {
	t.Helper()
	var enc bytes.Buffer
	w, err := age.Encrypt(&enc, to)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(key)
	w.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.files = map[string][]byte{"/my.fltr.us.crt": crt, "/my.fltr.us.key.age": enc.Bytes()}
}

func (p *published) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gets[r.URL.Path]++
	b, ok := p.files[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Write(b)
}

func newTestPageCert(t *testing.T, ca *testCA) (*pageCert, *published, *age.HybridIdentity) {
	t.Helper()
	id, _ := age.GenerateHybridIdentity()
	keyFile := t.TempDir() + "/page-cert.agekey"
	os.WriteFile(keyFile, []byte(id.String()+"\n"), 0o600)
	pub := &published{gets: map[string]int{}}
	srv := httptest.NewServer(pub)
	t.Cleanup(srv.Close)
	p, err := newPageCert(srv.URL+"/", keyFile, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p.roots = ca.pool
	return p, pub, id
}

func TestPageCertRefresh(t *testing.T) {
	ca := newTestCA(t)
	p, pub, id := newTestPageCert(t, ca)
	ctx := context.Background()

	if _, err := p.refresh(ctx); err == nil || p.get() != nil {
		t.Fatal("nothing published yet, but refresh took something")
	}

	crt, key := ca.issue(t, "my.fltr.us", time.Now().Add(-time.Hour))
	pub.set(t, id.Recipient(), crt, key)
	if took, err := p.refresh(ctx); !took || err != nil {
		t.Fatalf("refresh = %v, %v", took, err)
	}
	if c := p.get(); c == nil || c.Leaf.Subject.CommonName != "my.fltr.us" {
		t.Fatalf("get = %v", c)
	}

	// The same certificate again: not decrypted again.
	if took, err := p.refresh(ctx); took || err != nil {
		t.Errorf("same certificate: refresh = %v, %v", took, err)
	}
	if n := pub.gets["/my.fltr.us.key.age"]; n != 1 {
		t.Errorf("key fetched %d times, want 1", n)
	}

	// A newer one replaces it; an older one doesn't.
	newer, newerKey := ca.issue(t, "my.fltr.us", time.Now().Add(-time.Minute))
	pub.set(t, id.Recipient(), newer, newerKey)
	if took, err := p.refresh(ctx); !took || err != nil {
		t.Fatalf("newer: refresh = %v, %v", took, err)
	}
	pub.set(t, id.Recipient(), crt, key)
	if took, _ := p.refresh(ctx); took {
		t.Error("took an older certificate")
	}

	// Saved: a restart serves it before any download.
	p2 := &pageCert{dir: p.dir, roots: ca.pool, now: time.Now}
	p2.loadSaved()
	if c := p2.get(); c == nil || !bytes.Equal(c.Certificate[0], firstDER(newer)) {
		t.Error("the saved certificate wasn't loaded after a restart")
	}
}

func TestPageCertRejects(t *testing.T) {
	ca := newTestCA(t)
	other := newTestCA(t)
	now := time.Now().Add(-time.Hour)
	for name, setup := range map[string]func(p *pageCert, pub *published, id *age.HybridIdentity){
		"another name": func(p *pageCert, pub *published, id *age.HybridIdentity) {
			crt, key := ca.issue(t, "www.fltr.us", now)
			pub.set(t, id.Recipient(), crt, key)
		},
		"untrusted": func(p *pageCert, pub *published, id *age.HybridIdentity) {
			crt, key := other.issue(t, "my.fltr.us", now)
			pub.set(t, id.Recipient(), crt, key)
		},
		"key doesn't match": func(p *pageCert, pub *published, id *age.HybridIdentity) {
			crt, _ := ca.issue(t, "my.fltr.us", now)
			_, key := ca.issue(t, "my.fltr.us", now)
			pub.set(t, id.Recipient(), crt, key)
		},
		"expired": func(p *pageCert, pub *published, id *age.HybridIdentity) {
			crt, key := ca.issue(t, "my.fltr.us", time.Now().Add(-100*24*time.Hour))
			pub.set(t, id.Recipient(), crt, key)
		},
		"encrypted for someone else": func(p *pageCert, pub *published, id *age.HybridIdentity) {
			crt, key := ca.issue(t, "my.fltr.us", now)
			stranger, _ := age.GenerateHybridIdentity()
			pub.set(t, stranger.Recipient(), crt, key)
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, pub, id := newTestPageCert(t, ca)
			setup(p, pub, id)
			if took, err := p.refresh(context.Background()); took || err == nil || p.get() != nil {
				t.Errorf("refresh = %v, %v; get = %v", took, err, p.get())
			}
		})
	}
}

func TestPageCertExpiredNotServed(t *testing.T) {
	ca := newTestCA(t)
	p, pub, id := newTestPageCert(t, ca)
	crt, key := ca.issue(t, "my.fltr.us", time.Now().Add(-time.Hour))
	pub.set(t, id.Recipient(), crt, key)
	if _, err := p.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.now = func() time.Time { return time.Now().Add(91 * 24 * time.Hour) }
	if p.get() != nil {
		t.Error("served an expired certificate")
	}
}

// The workflow encrypts to keys/page-cert.recipient: it must be a key this
// age library can use.
func TestPageCertRecipient(t *testing.T) {
	b, err := os.ReadFile("keys/page-cert.recipient")
	if err != nil {
		t.Fatal(err)
	}
	rs, err := age.ParseRecipients(bytes.NewReader(b))
	if err != nil || len(rs) != 1 {
		t.Fatalf("keys/page-cert.recipient: %d recipients, %v", len(rs), err)
	}
}
