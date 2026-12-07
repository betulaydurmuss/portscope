// Package demo runs a lab of fake services on random loopback ports, so
// portscope can be shown scanning something without touching anything
// real. Each service only speaks the first line of its protocol.
package demo

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// Service is one fake listener.
type Service struct {
	Name     string
	Describe string
	handle   func(net.Conn)
}

func greet(banner string) func(net.Conn) {
	return func(c net.Conn) { _, _ = c.Write([]byte(banner)) }
}

func reply(answers func(line string) string) func(net.Conn) {
	return func(c net.Conn) {
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			return
		}
		if out := answers(strings.TrimRight(line, "\r\n")); out != "" {
			_, _ = c.Write([]byte(out))
		}
	}
}

func http(server string) func(net.Conn) {
	return reply(func(string) string {
		return "HTTP/1.1 200 OK\r\nServer: " + server + "\r\nContent-Type: text/html\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
	})
}

func mysql(version string) func(net.Conn) {
	return func(c net.Conn) {
		payload := append([]byte{0x0a}, version...)
		payload = append(payload, 0, 8, 0, 0, 0)
		pkt := append([]byte{byte(len(payload)), 0, 0, 0}, payload...)
		_, _ = c.Write(pkt)
	}
}

// Catalog is every service the lab can run.
var Catalog = []Service{
	{"ssh-old", "OpenSSH 7.4 (outdated)", greet("SSH-2.0-OpenSSH_7.4\r\n")},
	{"ssh", "OpenSSH 9.6", greet("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")},
	{"http-nginx", "nginx disclosing its version", http("nginx/1.18.0")},
	{"http-apache", "Apache with ServerTokens Prod", http("Apache")},
	{"redis-open", "Redis without a password", reply(func(l string) string {
		if strings.EqualFold(l, "PING") {
			return "+PONG\r\n"
		}
		return "-ERR unknown command '" + strings.Fields(l + " x")[0] + "'\r\n"
	})},
	{"redis-auth", "Redis with requirepass", reply(func(string) string { return "-NOAUTH Authentication required.\r\n" })},
	{"smtp", "Postfix", greet("220 mail.demo.example ESMTP Postfix\r\n")},
	{"ftp", "vsFTPd 3.0.3", greet("220 (vsFTPd 3.0.3)\r\n")},
	{"telnet", "telnetd login prompt", greet("\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\r\ndemo-host login: ")},
	{"mysql", "MySQL 5.7.33", mysql("5.7.33-log")},
	{"memcached", "memcached 1.6.21", reply(func(l string) string {
		if l == "version" {
			return "VERSION 1.6.21\r\n"
		}
		return "ERROR\r\n"
	})},
	{"vnc", "VNC server", greet("RFB 003.008\n")},
	{"silent", "accepts connections, says nothing", func(c net.Conn) { time.Sleep(2 * time.Second) }},
}

type running struct {
	svc  Service
	ln   net.Listener
	port int
	up   bool
}

// Lab is a set of fake services. Each keeps its port while stopped, so a
// rescan sees it as closed rather than gone from the plan.
type Lab struct {
	mu   sync.Mutex
	svcs map[string]*running
	wg   sync.WaitGroup
}

// Start launches the named services (all of Catalog when names is empty)
// on 127.0.0.1.
func Start(names ...string) (*Lab, error) {
	l := &Lab{svcs: map[string]*running{}}
	for _, s := range Catalog {
		if len(names) > 0 && !contains(names, s.Name) {
			continue
		}
		r := &running{svc: s}
		l.svcs[s.Name] = r
		if err := l.up(r); err != nil {
			l.Close()
			return nil, err
		}
	}
	if len(l.svcs) == 0 {
		return nil, fmt.Errorf("no such services: %v", names)
	}
	return l, nil
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func (l *Lab) up(r *running) error {
	addr := "127.0.0.1:0"
	if r.port != 0 {
		addr = fmt.Sprintf("127.0.0.1:%d", r.port)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	r.ln, r.port, r.up = ln, ln.Addr().(*net.TCPAddr).Port, true
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r.svc.handle(c)
			}()
		}
	}()
	return nil
}

// Toggle stops a running service or restarts a stopped one on its port.
func (l *Lab) Toggle(name string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, ok := l.svcs[name]
	if !ok {
		return false, fmt.Errorf("no service %q", name)
	}
	if r.up {
		r.up = false
		return false, r.ln.Close()
	}
	return true, l.up(r)
}

// Ports lists every service port, running or stopped, sorted.
func (l *Lab) Ports() []int {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]int, 0, len(l.svcs))
	for _, r := range l.svcs {
		out = append(out, r.port)
	}
	sort.Ints(out)
	return out
}

// Entry describes one service for printing.
type Entry struct {
	Name, Describe string
	Port           int
	Up             bool
}

// List describes the lab, sorted by port.
func (l *Lab) List() []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Entry
	for _, r := range l.svcs {
		out = append(out, Entry{r.svc.Name, r.svc.Describe, r.port, r.up})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

// Close stops every service.
func (l *Lab) Close() {
	l.mu.Lock()
	for _, r := range l.svcs {
		if r.up {
			_ = r.ln.Close()
			r.up = false
		}
	}
	l.mu.Unlock()
	l.wg.Wait()
}

// Churn toggles services on a schedule so successive scans differ: the
// open Redis, telnet, VNC and memcached each go away and come back.
func (l *Lab) Churn(ctx context.Context, every time.Duration, onChange func(name string, up bool)) {
	order := []string{"redis-open", "telnet", "vnc", "redis-open", "memcached", "telnet", "vnc", "memcached"}
	t := time.NewTicker(every)
	defer t.Stop()
	for i := 0; ; i++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			name := order[i%len(order)]
			if up, err := l.Toggle(name); err == nil && onChange != nil {
				onChange(name, up)
			}
		}
	}
}
