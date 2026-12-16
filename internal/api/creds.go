package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/atomicfile"
	"rsc.io/qr"
)

// Credentials are what an app needs to talk to gk-fltr: a bearer token and
// the pin of gk-fltr's self-signed TLS certificate.
type Credentials struct {
	Token string
	Cert  tls.Certificate
	// Pin is the SHA-256 hash of the certificate's public key (SPKI), as
	// "sha256/<base64>", the format OkHttp's CertificatePinner uses.
	Pin string
	// Dir is the directory the credentials are kept in.
	Dir string
}

// certCurve is the certificate key's curve: P-384, since the NSA's December
// 2026 advisory leaves P-256 off its approved list. A certificate with
// another key is replaced (and apps must pair again).
var certCurve = elliptic.P384()

// spkiPin returns "sha256/<base64>" of cert's public key.
func spkiPin(cert tls.Certificate) (string, error) {
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return "sha256/" + base64.StdEncoding.EncodeToString(sum[:]), nil
}

// pairOpenFile marks a token that no app has used yet. While it exists,
// an app on the home network may pair without the QR code (see
// Server.pairPost). Only a new token creates it, so devices paired before
// this existed stay closed. It holds when the pairing window started
// (RFC 3339), or nothing until the appliance's clock is set (see
// Config.PairWindow).
const pairOpenFile = "pair-open"

// PairOpen reports whether no app has paired with the current token yet.
func (c *Credentials) PairOpen() bool {
	_, err := os.Stat(filepath.Join(c.Dir, pairOpenFile))
	return err == nil
}

// pairWindowStart returns when the pairing window started: zero if it
// hasn't yet, or if pairing is closed.
func (c *Credentials) pairWindowStart() time.Time {
	b, err := os.ReadFile(filepath.Join(c.Dir, pairOpenFile))
	if err != nil {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	if err != nil {
		return time.Time{}
	}
	return t
}

// startPairWindow records that the pairing window started at t.
func (c *Credentials) startPairWindow(t time.Time) error {
	return atomicfile.Write(filepath.Join(c.Dir, pairOpenFile), []byte(t.UTC().Format(time.RFC3339)+"\n"), 0o600)
}

// closePairing records that an app has paired with the current token.
func (c *Credentials) closePairing() error {
	if err := os.Remove(filepath.Join(c.Dir, pairOpenFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// tokenLen is the length of a token: 32 random bytes, in hex.
const tokenLen = 64

// LoadCredentials reads the token and certificate from dir, creating them
// on first use. created reports whether the token is new, so pairing
// details can be shown.
//
// A token or certificate that is there but damaged (typically empty: the
// appliance lost power before a write reached the disk, as can happen right after
// a factory reset) is replaced as if it were missing, with a log line,
// rather than keeping fltr from starting. No app can use it anyway. A new
// token opens pairing, as after a factory reset.
func LoadCredentials(dir string) (c *Credentials, created bool, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	c = &Credentials{Dir: dir}
	tokenPath := filepath.Join(dir, "token")
	b, err := os.ReadFile(tokenPath)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, false, err
	default:
		c.Token = strings.TrimSpace(string(b))
		if !validToken(c.Token) {
			log.Printf("app API: %s is damaged (%d bytes); making a new token, so apps must pair again", tokenPath, len(b))
			c.Token = ""
		}
	}
	if c.Token == "" {
		raw := make([]byte, tokenLen/2)
		rand.Read(raw)
		c.Token = hex.EncodeToString(raw)
		// Mark the token unclaimed before saving it, so a crash in between
		// can't leave a fresh token that no app can pair with automatically.
		if err := atomicfile.Write(filepath.Join(dir, pairOpenFile), nil, 0o600); err != nil {
			return nil, false, err
		}
		if err := atomicfile.Write(tokenPath, []byte(c.Token+"\n"), 0o600); err != nil {
			return nil, false, err
		}
		created = true
	}

	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if c.Cert, err = loadCert(certPath, keyPath, certCurve); err != nil {
		return nil, false, err
	}
	if c.Pin, err = spkiPin(c.Cert); err != nil {
		return nil, false, err
	}
	return c, created, nil
}

// validToken reports whether t looks like a token LoadCredentials made.
func validToken(t string) bool {
	if len(t) != tokenLen {
		return false
	}
	_, err := hex.DecodeString(t)
	return err == nil
}

// loadCert loads the API's certificate and key, making new ones with a
// curve key if they're missing, there but unusable (empty or not PEM), or
// with another kind of key. Other errors, such as a disk that can't be
// read, are returned: the certificate may be fine.
func loadCert(certPath, keyPath string, curve elliptic.Curve) (tls.Certificate, error) {
	crt, err1 := os.ReadFile(certPath)
	key, err2 := os.ReadFile(keyPath)
	for _, err := range []error{err1, err2} {
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return tls.Certificate{}, err
		}
	}
	if err1 == nil && err2 == nil {
		c, err := tls.X509KeyPair(crt, key)
		switch {
		case err != nil:
			log.Printf("app API: %s or %s is damaged (%v); making a new certificate, so apps must pair again", certPath, keyPath, err)
		case !hasCurve(c, curve):
			log.Printf("app API: %s doesn't have a %s key; making a new certificate, so apps must pair again", certPath, curve.Params().Name)
		default:
			return c, nil
		}
	} else if err1 == nil || err2 == nil {
		log.Printf("app API: only one of %s and %s is there; making a new certificate, so apps must pair again", certPath, keyPath)
	}
	if err := newCert(certPath, keyPath, curve); err != nil {
		return tls.Certificate{}, fmt.Errorf("creating TLS certificate: %w", err)
	}
	return tls.LoadX509KeyPair(certPath, keyPath)
}

// hasCurve reports whether cert's key is an ECDSA key on curve.
func hasCurve(cert tls.Certificate, curve elliptic.Curve) bool {
	k, ok := cert.PrivateKey.(*ecdsa.PrivateKey)
	return ok && k.Curve == curve
}

// newCert writes a long-lived self-signed certificate. Apps trust it by its
// pin, not by name, so it needs no particular host name or address.
func newCert(certPath, keyPath string, curve elliptic.Curve) error {
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "gk-fltr"
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "gk-fltr " + host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(30, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := atomicfile.Write(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return err
	}
	return atomicfile.Write(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

// PairingURI returns the URI an app scans to pair with gk-fltr at baseURL,
// e.g. "fltr://pair?pin=sha256%2F...&token=...&url=https%3A%2F%2F192.168.1.1%3A8443".
func (c *Credentials) PairingURI(baseURL string) string {
	return "fltr://pair?" + url.Values{"url": {baseURL}, "token": {c.Token}, "pin": {c.Pin}}.Encode()
}

// QRText renders text as a QR code for a terminal, two modules per
// character row. Like qrencode -t UTF8, it draws light modules as blocks,
// so it scans on a dark background.
func QRText(text string) (string, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", err
	}
	const quiet = 2
	light := func(x, y int) bool {
		if x < 0 || y < 0 || x >= code.Size || y >= code.Size {
			return true
		}
		return !code.Black(x, y)
	}
	var b strings.Builder
	for y := -quiet; y < code.Size+quiet; y += 2 {
		for x := -quiet; x < code.Size+quiet; x++ {
			switch top, bot := light(x, y), light(x, y+1); {
			case top && bot:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bot:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// QRPNG renders text as a QR code PNG image.
func QRPNG(text string) ([]byte, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return nil, err
	}
	code.Scale = 8
	return code.PNG(), nil
}
