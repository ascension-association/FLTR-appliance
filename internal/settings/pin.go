package settings

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// pinRounds slows down guessing a PIN from a copy of the settings file.
// With 4 to 6 digits that only buys time: the lockout on FLTR's page is
// what keeps PINs from being guessed there.
const pinRounds = 50_000

// CheckPIN reports whether pin is 4 to 6 digits.
func CheckPIN(pin string) error {
	if len(pin) < 4 || len(pin) > 6 || strings.Trim(pin, "0123456789") != "" {
		return errors.New("a PIN is 4 to 6 digits")
	}
	return nil
}

// HashPIN returns what to store for pin: "pbkdf2-sha256$<salt>$<hash>".
func HashPIN(pin string) (string, error) {
	if err := CheckPIN(pin); err != nil {
		return "", err
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := pbkdf2.Key(sha256.New, pin, salt, pinRounds, 32)
	if err != nil {
		return "", err
	}
	return "pbkdf2-sha256$" + hex.EncodeToString(salt) + "$" + hex.EncodeToString(key), nil
}

// MatchPIN reports whether pin matches stored (from HashPIN).
func MatchPIN(stored, pin string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 3 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	salt, err1 := hex.DecodeString(parts[1])
	want, err2 := hex.DecodeString(parts[2])
	if err1 != nil || err2 != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pin, salt, pinRounds, len(want))
	return err == nil && hmac.Equal(got, want)
}
