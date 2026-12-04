package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"
)

// testPageCert is a certificate for my.fltr.us from a throwaway CA, which
// pool trusts.
func testPageCert(t *testing.T) (*tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "my.fltr.us"}, DNSNames: []string{"my.fltr.us"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

func TestListenPageTLS(t *testing.T) {
	f := newPageFixture(t)
	cert, pool := testPageCert(t)
	var cur *tls.Certificate
	f.srv.cfg.PageCert = func() *tls.Certificate { return cur }
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	if err := f.srv.ListenPageTLS(addr); err != nil {
		t.Fatal(err)
	}
	defer f.srv.Close()

	get := func(name string) (int, error) {
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: name},
		}}
		req, _ := http.NewRequest("GET", "https://"+addr+"/", nil)
		req.Host = name
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}

	// No certificate yet: the handshake fails, so browsers fall back to http://.
	if _, err := get("my.fltr.us"); err == nil {
		t.Error("answered HTTPS without a certificate")
	}
	if f.srv.pageURL() != "http://my.fltr.us" {
		t.Errorf("pageURL = %q without a certificate", f.srv.pageURL())
	}

	cur = cert
	if code, err := get("my.fltr.us"); err != nil || code != http.StatusOK {
		t.Errorf("https://my.fltr.us/ = %d, %v", code, err)
	}
	// Only for the name the certificate is for.
	if _, err := get("fltr.internal"); err == nil {
		t.Error("answered HTTPS for fltr.internal with my.fltr.us's certificate")
	}
	if f.srv.pageURL() != "https://my.fltr.us" {
		t.Errorf("pageURL = %q with a certificate", f.srv.pageURL())
	}
}
