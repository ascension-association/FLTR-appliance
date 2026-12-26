// Package family is the family's key: the appliance signs what it tells a
// phone with Roam Companion, and the phone obeys only what's signed with the
// key it was given when it was linked, whoever delivers it.
package family

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/ascension-association/FLTR-appliance/internal/atomicfile"
)

// Key is a family's private key: ECDSA P-384, as the API's certificate,
// which every supported Android version can verify.
type Key struct{ k *ecdsa.PrivateKey }

// Load reads the key in path. The error is os.ErrNotExist if there's none.
func Load(path string) (*Key, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p, _ := pem.Decode(b)
	if p == nil {
		return nil, fmt.Errorf("%s: not a PEM file", path)
	}
	any, err := x509.ParsePKCS8PrivateKey(p.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	k, ok := any.(*ecdsa.PrivateKey)
	if !ok || k.Curve != elliptic.P384() {
		return nil, fmt.Errorf("%s: not a P-384 key", path)
	}
	return &Key{k}, nil
}

// Create makes a new key and saves it in path, replacing what's there.
func Create(path string) (*Key, error) {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	if err := atomicfile.Write(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return &Key{k}, nil
}

// Public returns the public key, as base64 of its SPKI (Java's
// X509EncodedKeySpec).
func (k *Key) Public() string {
	der, err := x509.MarshalPKIXPublicKey(&k.k.PublicKey)
	if err != nil {
		panic(err) // a P-384 key always marshals
	}
	return base64.StdEncoding.EncodeToString(der)
}

// Signed is a signed message.
type Signed struct {
	// Payload is base64 of the exact bytes that were signed.
	Payload string `json:"payload"`
	// Signature is base64 of the ASN.1 ECDSA signature (Java's
	// SHA384withECDSA) of the purpose, a newline and the payload's bytes.
	Signature string `json:"signature"`
}

// Sign signs payload for a purpose, such as "fltr-companion-rules-v1", so a
// message signed for one can't pass for another.
func (k *Key) Sign(purpose string, payload []byte) (Signed, error) {
	sig, err := ecdsa.SignASN1(rand.Reader, k.k, digest(purpose, payload))
	if err != nil {
		return Signed{}, err
	}
	return Signed{base64.StdEncoding.EncodeToString(payload), base64.StdEncoding.EncodeToString(sig)}, nil
}

func digest(purpose string, payload []byte) []byte {
	h := sha512.New384()
	h.Write([]byte(purpose + "\n"))
	h.Write(payload)
	return h.Sum(nil)
}

// ErrSignature is a message that isn't signed with the family's key.
var ErrSignature = errors.New("not signed by this family's appliance")

// Verify returns the payload of m if the key with this public key (see
// Public) signed it for purpose.
func Verify(public, purpose string, m Signed) ([]byte, error) {
	der, err := base64.StdEncoding.DecodeString(public)
	if err != nil {
		return nil, fmt.Errorf("family key: %w", err)
	}
	any, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("family key: %w", err)
	}
	pub, ok := any.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P384() {
		return nil, errors.New("family key: not a P-384 key")
	}
	payload, err := base64.StdEncoding.DecodeString(m.Payload)
	if err != nil {
		return nil, ErrSignature
	}
	sig, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil || !ecdsa.VerifyASN1(pub, digest(purpose, payload), sig) {
		return nil, ErrSignature
	}
	return payload, nil
}
