package reset

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// keyRestart is KEY_RESTART, the code the R76S device tree gives its RST
// button (gpio-keys, "reset").
const keyRestart = 0x198

const (
	evKey    = 0x01
	keyMax   = 0x2ff
	keyBytes = keyMax/8 + 1
)

// ioctl request numbers from linux/input.h: _IOC(_IOC_READ, 'E', nr, size).
func eviocRead(nr, size uintptr) uintptr { return 2<<30 | size<<16 | 'E'<<8 | nr }

var (
	eviocgkey     = eviocRead(0x18, keyBytes)       // EVIOCGKEY: keys held now
	eviocgbitKey  = eviocRead(0x20+evKey, keyBytes) // EVIOCGBIT(EV_KEY): keys it has
	eviocgname    = eviocRead(0x06, 256)            // EVIOCGNAME
	devInput      = "/dev/input"
	sysLEDs       = "/sys/class/leds"
	powerLEDGlobs = []string{"*:power", "*:status"}
)

// evdev is an input device with the reset key.
type evdev struct{ f *os.File }

// FindButton opens the input device of a gpio-keys button sending
// KEY_RESTART, or returns an error if there is none (not an R76S, or /dev
// isn't the host's).
func FindButton() (Button, error) {
	paths, _ := filepath.Glob(filepath.Join(devInput, "event*"))
	for _, p := range paths {
		f, err := os.OpenFile(p, os.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		var name [256]byte
		var bits [keyBytes]byte
		if ioctl(f, eviocgname, unsafe.Pointer(&name[0])) == nil &&
			strings.Contains(cstr(name[:]), "gpio-keys") &&
			ioctl(f, eviocgbitKey, unsafe.Pointer(&bits[0])) == nil &&
			bits[keyRestart/8]&(1<<(keyRestart%8)) != 0 {
			return &evdev{f}, nil
		}
		f.Close()
	}
	return nil, errors.New("no reset button (gpio-keys with KEY_RESTART) in " + devInput)
}

// Held reads whether the key is down now, rather than waiting for a press:
// the button was pressed before FLTR started.
func (e *evdev) Held() (bool, error) {
	var keys [keyBytes]byte
	if err := ioctl(e.f, eviocgkey, unsafe.Pointer(&keys[0])); err != nil {
		return false, err
	}
	return keys[keyRestart/8]&(1<<(keyRestart%8)) != 0, nil
}

func (e *evdev) Close() error { return e.f.Close() }

func ioctl(f *os.File, req uintptr, p unsafe.Pointer) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var errno unix.Errno
	if err := rc.Control(func(fd uintptr) {
		_, _, errno = unix.Syscall(unix.SYS_IOCTL, fd, req, uintptr(p))
	}); err != nil {
		return err
	}
	if errno != 0 {
		return errno
	}
	return nil
}

func cstr(b []byte) string {
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// sysLED is a Linux LED class device, e.g. /sys/class/leds/red:power.
// Writing it needs /sys/devices/platform/gpio-leds/leds bound writable into
// the container (ramekin device set --bind); without that, it does nothing.
type sysLED struct {
	dir     string
	trigger string // what it showed before, e.g. "heartbeat"
}

// FindLED returns the power LED, or nil if there is none or it can't be
// written: through the Ramekin agent's LED API when it has one, or else
// /sys, writable only with a bind. Finding it may change it; Restore puts
// it back.
func FindLED() LED {
	if sock := os.Getenv("RAMEKIN_AGENT_SOCKET"); sock != "" {
		if l := findAgentLED(sock); l != nil {
			return l
		}
	}
	for _, g := range powerLEDGlobs {
		ms, _ := filepath.Glob(filepath.Join(sysLEDs, g))
		for _, dir := range ms {
			trig, err := os.ReadFile(filepath.Join(dir, "trigger"))
			if err != nil {
				continue
			}
			l := &sysLED{dir: dir, trigger: current(string(trig))}
			if l.write("trigger", "none") != nil {
				continue // read-only /sys: no bind
			}
			return l
		}
	}
	return nil
}

// current returns the selected trigger, shown in brackets: "none
// [heartbeat] netdev" -> "heartbeat".
func current(s string) string {
	for _, f := range strings.Fields(s) {
		if strings.HasPrefix(f, "[") && strings.HasSuffix(f, "]") {
			return f[1 : len(f)-1]
		}
	}
	return "none"
}

func (l *sysLED) String() string { return filepath.Base(l.dir) + " (/sys)" }

func (l *sysLED) write(file, v string) error {
	return os.WriteFile(filepath.Join(l.dir, file), []byte(v), 0)
}

func (l *sysLED) Flash(on bool) {
	if on {
		l.write("brightness", "1")
	} else {
		l.write("brightness", "0")
	}
}

func (l *sysLED) Off() { l.write("brightness", "0") }

func (l *sysLED) Restore() {
	l.write("trigger", l.trigger)
	if l.trigger == "none" {
		l.write("brightness", "0")
	}
}

// agentLED is an LED driven through the Ramekin agent's API on its Unix
// socket (ramekind v0.3.15+), which blinks it and puts it back if FLTR
// stops.
type agentLED struct {
	c        *http.Client
	name     string
	blinking bool
}

func findAgentLED(sock string) LED {
	c := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}
	resp, err := c.Get("http://agent/v1/leds")
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var leds []struct {
		Name string `json:"name"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&leds) != nil {
		return nil
	}
	for _, g := range powerLEDGlobs {
		for _, l := range leds {
			if ok, _ := path.Match(g, l.Name); ok {
				return &agentLED{c: c, name: l.Name}
			}
		}
	}
	return nil
}

func (l *agentLED) set(mode string) {
	b, _ := json.Marshal(map[string]string{"mode": mode})
	req, err := http.NewRequest(http.MethodPut, "http://agent/v1/leds/"+l.name, bytes.NewReader(b))
	if err != nil {
		return
	}
	if resp, err := l.c.Do(req); err == nil {
		resp.Body.Close()
	}
}

// Flash starts the agent's own fast blink, once.
func (l *agentLED) Flash(bool) {
	if !l.blinking {
		l.blinking = true
		l.set("blink")
	}
}

func (l *agentLED) String() string { return l.name + " (Ramekin agent)" }

func (l *agentLED) Off()     { l.blinking = false; l.set("off") }
func (l *agentLED) Restore() { l.blinking = false; l.set("default") }
