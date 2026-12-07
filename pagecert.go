package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"filippo.io/age"
)

const (
	// pageCertName is the name the page's certificate is for: my.fltr.us
	// only, never a wildcard, as every appliance holds its key.
	pageCertName = "my.fltr.us"
	// pageCertBase is where .github/workflows/page-cert.yml publishes it.
	pageCertBase = "https://raw.githubusercontent.com/ascension-association/FLTR-appliance/page-cert/"
	// pageCertKey decrypts the published key: keys/page-cert.agekey, built
	// into the image (fltr.def), whose recipient the workflow encrypts to.
	pageCertKey = "/etc/fltr/page-cert.agekey"

	pageCertEvery = 12 * time.Hour
	pageCertRetry = time.Hour
	pageCertMax   = 64 << 10 // bytes per file
)

// pageCert keeps the publicly trusted certificate for FLTR's page, so it
// can answer HTTPS: browsers that try HTTPS first warn about, or refuse, an
// HTTP-only page. It fetches the certificate and its encrypted key, and
// takes them only when they're trusted for my.fltr.us, current, match each
// other and are newer than what it has; the last good pair is saved in dir
// and served while the download fails.
type pageCert struct {
	base     string // URL the files are under
	identity age.Identity
	dir      string
	client   *http.Client
	now      func() time.Time
	roots    *x509.CertPool // nil: the system's
	cur      atomic.Pointer[tls.Certificate]
}

// newPageCert reads the decryption key and loads the saved certificate.
func newPageCert(base, keyFile, dir string) (*pageCert, error) {
	b, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, err
	}
	ids, err := age.ParseIdentities(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", keyFile, err)
	}
	if len(ids) != 1 {
		return nil, fmt.Errorf("%s: want 1 key, have %d", keyFile, len(ids))
	}
	p := &pageCert{base: base, identity: ids[0], dir: dir, client: &http.Client{Timeout: time.Minute}, now: time.Now}
	p.loadSaved()
	return p, nil
}

func (p *pageCert) certPath() string { return filepath.Join(p.dir, "page-cert.crt") }
func (p *pageCert) keyPath() string  { return filepath.Join(p.dir, "page-cert.key") }

// loadSaved takes the saved certificate, checked as when it was saved,
// whatever the clock says: it may not be set yet after a start.
func (p *pageCert) loadSaved() {
	crt, err1 := os.ReadFile(p.certPath())
	key, err2 := os.ReadFile(p.keyPath())
	if err1 != nil || err2 != nil {
		return
	}
	c, err := p.check(crt, key, time.Time{})
	if err != nil {
		log.Printf("page certificate: saved one: %v", err)
		return
	}
	p.cur.Store(c)
}

// get is the certificate to serve, or nil while there's none or it has
// expired: no HTTPS is better than an expired certificate's warning.
func (p *pageCert) get() *tls.Certificate {
	c := p.cur.Load()
	if c == nil || p.now().After(c.Leaf.NotAfter) {
		return nil
	}
	return c
}

// check parses and checks a certificate chain and key: they match, and the
// chain is trusted for pageCertName at "at" (zero: at its own start, which
// checks everything but the clock).
func (p *pageCert) check(crt, key []byte, at time.Time) (*tls.Certificate, error) {
	c, err := tls.X509KeyPair(crt, key)
	if err != nil {
		return nil, err
	}
	leaf := c.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
			return nil, err
		}
		c.Leaf = leaf
	}
	inter := x509.NewCertPool()
	for _, der := range c.Certificate[1:] {
		ic, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		inter.AddCert(ic)
	}
	if at.IsZero() {
		at = leaf.NotBefore.Add(time.Second)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       pageCertName,
		Roots:         p.roots,
		Intermediates: inter,
		CurrentTime:   at,
	}); err != nil {
		return nil, err
	}
	return &c, nil
}

// refresh fetches the published certificate, and takes it if it's good and
// newer than the current one. It reports whether it took it.
func (p *pageCert) refresh(ctx context.Context) (bool, error) {
	crt, err := p.fetch(ctx, pageCertName+".crt")
	if err != nil {
		return false, err
	}
	if cur := p.cur.Load(); cur != nil && bytes.Equal(firstDER(crt), cur.Certificate[0]) {
		return false, nil // the same one: nothing to decrypt
	}
	enc, err := p.fetch(ctx, pageCertName+".key.age")
	if err != nil {
		return false, err
	}
	r, err := age.Decrypt(bytes.NewReader(enc), p.identity)
	if err != nil {
		return false, fmt.Errorf("decrypting the key: %w", err)
	}
	key, err := io.ReadAll(io.LimitReader(r, pageCertMax))
	if err != nil {
		return false, fmt.Errorf("decrypting the key: %w", err)
	}
	c, err := p.check(crt, key, p.now())
	if err != nil {
		return false, err
	}
	if cur := p.cur.Load(); cur != nil && !c.Leaf.NotBefore.After(cur.Leaf.NotBefore) {
		return false, nil // not newer than ours
	}
	if err := writeFileAtomic(p.keyPath(), key); err != nil {
		return false, err
	}
	if err := writeFileAtomic(p.certPath(), crt); err != nil {
		return false, err
	}
	p.cur.Store(c)
	return true, nil
}

func (p *pageCert) fetch(ctx context.Context, name string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+name, nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", name, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, pageCertMax+1))
	if err != nil {
		return nil, err
	}
	if len(b) > pageCertMax {
		return nil, fmt.Errorf("%s: too large", name)
	}
	return b, nil
}

// run refreshes now and every 12 hours (hourly after a failure) until ctx
// ends.
func (p *pageCert) run(ctx context.Context) {
	for {
		wait := pageCertEvery
		took, err := p.refresh(ctx)
		switch {
		case errors.Is(err, context.Canceled):
			return
		case err != nil:
			log.Printf("page certificate: %v", err)
			wait = pageCertRetry
		case took:
			c := p.cur.Load()
			log.Printf("page certificate: https://%s/ until %s", pageCertName, c.Leaf.NotAfter.Format(time.DateOnly))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// firstDER is the first certificate in a PEM chain, or nil.
func firstDER(crt []byte) []byte {
	for {
		var b *pem.Block
		if b, crt = pem.Decode(crt); b == nil {
			return nil
		}
		if b.Type == "CERTIFICATE" {
			return b.Bytes
		}
	}
}
