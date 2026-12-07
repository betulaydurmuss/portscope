package scan

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/betulaydurmuss/portscope/internal/target"
)

// listen starts a loopback listener that runs serve for each connection.
func listen(t *testing.T, serve func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				serve(c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// closedPort returns a loopback port with nothing listening.
func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

func collect(t *testing.T, ports []int, opt Options) map[int]Result {
	t.Helper()
	var mu sync.Mutex
	out := map[int]Result{}
	hosts := []target.Host{{Addr: netip.MustParseAddr("127.0.0.1")}}
	if err := Run(context.Background(), hosts, ports, opt, func(r Result) {
		mu.Lock()
		defer mu.Unlock()
		out[r.Port] = r
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func fast() Options {
	o := Defaults()
	o.Timeout = 3 * time.Second // Windows takes ~2s to refuse on loopback
	o.BannerWait = 300 * time.Millisecond
	o.Rate = 0
	return o
}

func TestBannerAndProbes(t *testing.T) {
	ssh := listen(t, func(c net.Conn) { _, _ = c.Write([]byte("SSH-2.0-OpenSSH_7.4\r\n")) })
	http := listen(t, func(c net.Conn) {
		buf := make([]byte, 256)
		n, _ := c.Read(buf)
		if string(buf[:4]) == "HEAD" && n > 0 {
			_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n\r\n"))
		}
	})
	redis := listen(t, func(c net.Conn) {
		buf := make([]byte, 256)
		n, _ := c.Read(buf)
		if string(buf[:n]) == "PING\r\n" {
			_, _ = c.Write([]byte("+PONG\r\n"))
		} else {
			_, _ = c.Write([]byte("-ERR unknown command 'HEAD'\r\n"))
		}
	})
	silent := listen(t, func(c net.Conn) { time.Sleep(time.Second) })
	closed := closedPort(t)

	got := collect(t, []int{ssh, http, redis, silent, closed}, fast())
	if r := got[ssh]; r.State != Open || r.Match.Product != "OpenSSH" || r.Banner != `SSH-2.0-OpenSSH_7.4\r\n` || r.Probe != "" {
		t.Errorf("ssh %+v", r)
	}
	if r := got[http]; r.Match.Service != "http" || r.Match.Version != "1.18.0" || r.Probe != "http" {
		t.Errorf("http %+v", r)
	}
	if r := got[redis]; r.Match.Service != "redis" || r.Match.Auth != "none" || r.Probe != "redis" {
		t.Errorf("redis %+v", r)
	}
	if r := got[silent]; r.State != Open || r.Match.Info != "silent" {
		t.Errorf("silent %+v", r)
	}
	if r := got[closed]; r.State == Open {
		t.Errorf("closed port reported open: %+v", r)
	}
	if len(got) != 5 {
		t.Fatalf("results %d", len(got))
	}
}

func TestNoGrab(t *testing.T) {
	p := listen(t, func(c net.Conn) { _, _ = c.Write([]byte("SSH-2.0-x\r\n")) })
	o := fast()
	o.Grab = false
	if r := collect(t, []int{p}, o)[p]; r.State != Open || r.Banner != "" {
		t.Fatalf("%+v", r)
	}
}

func TestRateLimit(t *testing.T) {
	ports := make([]int, 10)
	for i := range ports {
		ports[i] = closedPort(t)
	}
	o := fast()
	o.Rate = 50
	o.Grab = false
	o.Dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Err: errRefused{}}
	}
	start := time.Now()
	collect(t, ports, o)
	if el := time.Since(start); el < 180*time.Millisecond {
		t.Fatalf("10 probes at 50/s took only %v", el)
	}
}

type errRefused struct{}

func (errRefused) Error() string   { return "connection refused" }
func (errRefused) Timeout() bool   { return false }
func (errRefused) Temporary() bool { return false }

type errTimeout struct{}

func (errTimeout) Error() string   { return "i/o timeout" }
func (errTimeout) Timeout() bool   { return true }
func (errTimeout) Temporary() bool { return true }

func TestClassify(t *testing.T) {
	if classify(&net.OpError{Op: "dial", Err: errTimeout{}}) != Filtered {
		t.Fatal("timeout must be filtered")
	}
	if classify(&net.OpError{Op: "dial", Err: errRefused{}}) != Closed {
		t.Fatal("refused must be closed")
	}
	if classify(context.DeadlineExceeded) != Filtered {
		t.Fatal("deadline must be filtered")
	}
}

func TestCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ports := make([]int, 100)
	for i := range ports {
		ports[i] = 1 + i
	}
	o := fast()
	o.Rate = 1
	err := Run(ctx, []target.Host{{Addr: netip.MustParseAddr("127.0.0.1")}}, ports, o, func(Result) {})
	if err == nil {
		t.Fatal("cancelled scan must report the context error")
	}
}
