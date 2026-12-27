package network

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/filter"
)

// SocketName is the abstract Unix socket network protection listens on.
const SocketName = "fltr-network"

// ExitRunning is network protection's exit status when another instance holds the
// control socket.
const ExitRunning = 3

// ErrRunning means another network protection process holds the control socket.
var ErrRunning = errors.New("network protection is already running")

// maxPending bounds the log lines kept while no one is attached.
const maxPending = 500

// Control is network protection's control socket. Holding it ensures a single
// instance. A client sends one line:
//
//	logs   receive log lines (those held while no one was attached, then new
//	       ones) until the connection closes; a new "logs" client replaces it
//	stop   stop network protection; answered with "ok"
//	check NAME
//	       what a device looking up the site NAME gets; answered with a
//	       filter.SiteCheck in JSON, or nothing while there's no resolver
//
// Only processes of the same user may connect. Control is also an
// io.Writer for the log package.
type Control struct {
	ln         *net.UnixListener
	stopping   chan struct{}
	stopOnce   sync.Once
	attached   chan struct{}
	attachOnce sync.Once

	mu      sync.Mutex
	sub     net.Conn
	pending [][]byte
	check   func(name string) filter.SiteCheck
}

// Listen takes the control socket name, or returns ErrRunning.
func Listen(name string) (*Control, error) {
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: "@" + name, Net: "unix"})
	if errors.Is(err, syscall.EADDRINUSE) {
		return nil, ErrRunning
	}
	if err != nil {
		return nil, err
	}
	c := &Control{ln: ln, stopping: make(chan struct{}), attached: make(chan struct{})}
	go c.serve()
	return c, nil
}

// Stopping is closed when a client asks network protection to stop.
func (c *Control) Stopping() <-chan struct{} { return c.stopping }

// Attached is closed when a log client first attaches.
func (c *Control) Attached() <-chan struct{} { return c.attached }

// SetCheck sets what answers "check" (see CheckSite).
func (c *Control) SetCheck(f func(name string) filter.SiteCheck) {
	c.mu.Lock()
	c.check = f
	c.mu.Unlock()
}

// Close releases the socket and detaches any log client.
func (c *Control) Close() error {
	c.mu.Lock()
	if c.sub != nil {
		c.sub.Close()
		c.sub = nil
	}
	c.mu.Unlock()
	return c.ln.Close()
}

// Write sends one log line to the attached client, or holds it until one
// attaches. It never fails, so logging never blocks network protection.
func (c *Control) Write(p []byte) (int, error) {
	line := append([]byte(nil), p...)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sub != nil {
		c.sub.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := c.sub.Write(line); err == nil {
			return len(p), nil
		}
		c.sub.Close()
		c.sub = nil
	}
	if len(c.pending) >= maxPending {
		c.pending = c.pending[1:]
	}
	c.pending = append(c.pending, line)
	return len(p), nil
}

func (c *Control) serve() {
	for {
		conn, err := c.ln.AcceptUnix()
		if err != nil {
			return
		}
		go c.handle(conn)
	}
}

func (c *Control) handle(conn *net.UnixConn) {
	if !sameUser(conn) {
		conn.Close()
		return
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(conn)
	cmd, err := r.ReadString('\n')
	if err != nil {
		conn.Close()
		return
	}
	conn.SetReadDeadline(time.Time{})
	if name, ok := strings.CutPrefix(cmd, "check "); ok {
		defer conn.Close()
		c.mu.Lock()
		check := c.check
		c.mu.Unlock()
		if check == nil {
			return
		}
		if b, err := json.Marshal(check(strings.TrimSpace(name))); err == nil {
			conn.SetWriteDeadline(time.Now().Add(time.Second))
			conn.Write(append(b, '\n'))
		}
		return
	}
	switch cmd {
	case "stop\n":
		c.stopOnce.Do(func() { close(c.stopping) })
		conn.Write([]byte("ok\n"))
		conn.Close()
	case "logs\n":
		c.mu.Lock()
		if c.sub != nil {
			c.sub.Close()
		}
		c.sub = conn
		for len(c.pending) > 0 {
			conn.SetWriteDeadline(time.Now().Add(time.Second))
			if _, err := conn.Write(c.pending[0]); err != nil {
				break
			}
			c.pending = c.pending[1:]
		}
		c.mu.Unlock()
		c.attachOnce.Do(func() { close(c.attached) })
		// The client only reads; its closing ends the subscription.
		r.ReadByte()
		c.mu.Lock()
		if c.sub == conn {
			c.sub = nil
		}
		c.mu.Unlock()
		conn.Close()
	default:
		conn.Close()
	}
}

// sameUser reports whether conn's peer runs as this process's user.
func sameUser(conn *net.UnixConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var cred *syscall.Ucred
	raw.Control(func(fd uintptr) {
		cred, err = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	return err == nil && cred != nil && int(cred.Uid) == os.Getuid()
}

// Dial connects to the control socket name, and only to one network
// protection listens on as this process's user: an abstract socket has no
// file permissions, so another user could listen on the name first.
func Dial(name string) (*net.UnixConn, error) {
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: "@" + name, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if !sameUser(c) {
		c.Close()
		return nil, fmt.Errorf("control socket @%s belongs to another user", name)
	}
	return c, nil
}

// ErrNoCheck means network protection isn't running, or hasn't started its
// resolver, so it can't check a site.
var ErrNoCheck = errors.New("network protection isn't running")

// checkWait is how long CheckSite waits for the answer: past the resolver's
// own time limit for both upstreams, for IPv4 and IPv6.
const checkWait = 12 * time.Second

// CheckSite asks the network protection on the control socket name what a
// device looking up site gets.
func CheckSite(name, site string) (filter.SiteCheck, error) {
	var res filter.SiteCheck
	conn, err := Dial(name)
	if err != nil {
		return res, ErrNoCheck
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(checkWait))
	if _, err := fmt.Fprintf(conn, "check %s\n", site); err != nil {
		return res, err
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if errors.Is(err, io.EOF) {
		return res, ErrNoCheck
	}
	if err != nil {
		return res, err
	}
	return res, json.Unmarshal(line, &res)
}
