package family

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "family.key")
	if _, err := Load(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load without a key = %v", err)
	}
	k, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("key file mode = %v", st.Mode())
	}
	again, err := Load(path)
	if err != nil || again.Public() != k.Public() {
		t.Fatalf("Load = %v, or another key", err)
	}
	m, err := again.Sign("rules", []byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := Verify(k.Public(), "rules", m); err != nil || string(b) != `{"a":1}` {
		t.Errorf("Verify = %q, %v", b, err)
	}
	if _, err := Verify(k.Public(), "other", m); !errors.Is(err, ErrSignature) {
		t.Errorf("another purpose: %v", err)
	}
	bad := m
	bad.Payload = base64.StdEncoding.EncodeToString([]byte(`{"a":2}`))
	if _, err := Verify(k.Public(), "rules", bad); !errors.Is(err, ErrSignature) {
		t.Errorf("a changed payload: %v", err)
	}
	other, _ := Create(filepath.Join(t.TempDir(), "k"))
	if _, err := Verify(other.Public(), "rules", m); !errors.Is(err, ErrSignature) {
		t.Errorf("another family's key: %v", err)
	}
	os.WriteFile(path, nil, 0o600)
	if _, err := Load(path); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Errorf("a damaged key = %v", err)
	}
}
