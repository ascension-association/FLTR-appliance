package settings

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/policy"
)

func TestLoadEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(path)
	if err != nil || len(s.Users) != 0 || s.Names == nil {
		t.Fatalf("Load(empty) = %+v, %v", s, err)
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Error("Load(invalid) succeeded")
	}
}

func TestSaveLoadApply(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if s, err := Load(path); err != nil || len(s.Users) != 0 {
		t.Fatalf("Load(missing) = %+v, %v", s, err)
	}
	hour := int64(3600)
	s := &Settings{Users: map[string]User{
		"alice": {AllowanceSeconds: &hour, Devices: []Device{{"mac", "02:00:00:00:00:01"}}},
		"bob":   {Devices: []Device{{"ip", "192.168.1.40/32"}}},
	}}
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	s, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}

	c := s.Clone()
	*c.Users["alice"].AllowanceSeconds = 1
	c.Users["alice"].Devices[0].Value = "x"
	if *s.Users["alice"].AllowanceSeconds != 3600 || s.Users["alice"].Devices[0].Value != "02:00:00:00:00:01" {
		t.Fatal("Clone shares memory with the original")
	}

	var b policy.Builder
	b.SetDefaultAllowance(30 * time.Minute)
	if err := s.Apply(&b); err != nil {
		t.Fatal(err)
	}
	p := b.Policy()
	if a, ok := p.Allowance("user:alice"); !ok || a != time.Hour {
		t.Errorf("alice allowance = %v, %v", a, ok)
	}
	if m, _ := p.Match(netip.MustParseAddr("192.168.1.40"), nil, ""); m.User != "bob" || m.Allowance != 30*time.Minute {
		t.Errorf("bob match = %+v", m)
	}

	bad := &Settings{Users: map[string]User{"carol": {Devices: []Device{{"ja4", "t13*"}}}}}
	if err := bad.Apply(&policy.Builder{}); err == nil {
		t.Error("ja4 device: no error")
	}
}

// Clone copies every field: one it leaves out is reset whenever the app
// changes any other setting.
func TestCloneComplete(t *testing.T) {
	allowance := int64(3600)
	s := &Settings{
		Users: map[string]User{"kid": {
			AllowanceSeconds: &allowance,
			Devices:          []Device{{Type: "mac", Value: "aa:bb:cc:dd:ee:01"}},
			Bedtime:          &Bedtime{From: "21:00", To: "07:00"},
			PIN:              "x",
		}},
		Names:        map[string]string{"mac aa:bb:cc:dd:ee:01": "Tablet"},
		Protocols:    []string{"bittorrent"},
		Allow:        []string{"example.com"},
		TimeZone:     "America/Denver",
		SignIn:       true,
		Blocked:      []string{"aa:bb:cc:dd:ee:02"},
		BlockIPv6:    true,
		SteerExclude: []string{"192.168.1.3"},
		SmartHome:    []string{"aa:bb:cc:dd:ee:03"},
		DeviceAllow:  map[string][]string{"aa:bb:cc:dd:ee:03": {"nest.com"}},
	}
	// Every field is set above, so a new one can't be forgotten here.
	v := reflect.ValueOf(*s)
	for i := range v.NumField() {
		if v.Field(i).IsZero() {
			t.Fatalf("set %s in this test", v.Type().Field(i).Name)
		}
	}
	c := s.Clone()
	if !reflect.DeepEqual(c, s) {
		t.Errorf("Clone() = %+v, want %+v", c, s)
	}
	c.Users["kid"].Devices[0].Value = "changed"
	*c.Users["kid"].AllowanceSeconds = 1
	c.SteerExclude[0] = "changed"
	c.SmartHome[0] = "changed"
	c.DeviceAllow["aa:bb:cc:dd:ee:03"][0] = "changed"
	if s.Users["kid"].Devices[0].Value == "changed" || *s.Users["kid"].AllowanceSeconds == 1 || s.SteerExclude[0] == "changed" ||
		s.SmartHome[0] == "changed" || s.DeviceAllow["aa:bb:cc:dd:ee:03"][0] == "changed" {
		t.Error("Clone shares memory with the original")
	}
}
