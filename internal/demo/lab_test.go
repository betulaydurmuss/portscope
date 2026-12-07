package demo

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/betulaydurmuss/portscope/internal/risk"
	"github.com/betulaydurmuss/portscope/internal/scan"
	"github.com/betulaydurmuss/portscope/internal/target"
)

func scanLab(t *testing.T, l *Lab) map[int]scan.Result {
	t.Helper()
	o := scan.Defaults()
	o.Rate = 0
	o.Timeout = 3 * time.Second
	o.BannerWait = 400 * time.Millisecond
	var mu sync.Mutex
	out := map[int]scan.Result{}
	err := scan.Run(context.Background(), []target.Host{{Addr: netip.MustParseAddr("127.0.0.1")}}, l.Ports(), o, func(r scan.Result) {
		mu.Lock()
		out[r.Port] = r
		mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestLabIsIdentified(t *testing.T) {
	l, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := scanLab(t, l)
	want := map[string]string{
		"ssh-old": "ssh", "ssh": "ssh", "http-nginx": "http", "http-apache": "http", "redis-open": "redis",
		"redis-auth": "redis", "smtp": "smtp", "ftp": "ftp", "telnet": "telnet", "mysql": "mysql",
		"memcached": "memcached", "vnc": "vnc", "silent": "unknown",
	}
	var results []scan.Result
	for _, e := range l.List() {
		r := got[e.Port]
		if r.State != scan.Open || r.Match.Service != want[e.Name] {
			t.Errorf("%s on %d: %s %+v", e.Name, e.Port, r.State, r.Match)
		}
		results = append(results, r)
	}
	rules := map[string]bool{}
	for _, f := range risk.Assess(results) {
		rules[f.Rule] = true
	}
	for _, r := range risk.Rules {
		if !rules[r.Name] {
			t.Errorf("rule %s never fires on the lab", r.Name)
		}
	}
}

func TestToggleKeepsPort(t *testing.T) {
	l, err := Start("redis-open", "ssh")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	before := l.Ports()
	if up, err := l.Toggle("redis-open"); err != nil || up {
		t.Fatalf("stop: %v %v", up, err)
	}
	var redisPort int
	for _, e := range l.List() {
		if e.Name == "redis-open" {
			redisPort = e.Port
		}
	}
	if r := scanLab(t, l)[redisPort]; r.State == scan.Open {
		t.Fatal("stopped service still open")
	}
	if up, err := l.Toggle("redis-open"); err != nil || !up {
		t.Fatalf("restart: %v %v", up, err)
	}
	if after := l.Ports(); len(after) != len(before) || after[0] != before[0] || after[1] != before[1] {
		t.Fatalf("ports moved: %v -> %v", before, after)
	}
	if _, err := l.Toggle("nope"); err == nil {
		t.Fatal("unknown service")
	}
	if _, err := Start("nope"); err == nil {
		t.Fatal("unknown service started")
	}
}

func TestChurn(t *testing.T) {
	l, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	var mu sync.Mutex
	var names []string
	go l.Churn(ctx, 5*time.Millisecond, func(n string, _ bool) { mu.Lock(); names = append(names, n); mu.Unlock() })
	time.Sleep(60 * time.Millisecond)
	cancel()
	mu.Lock()
	defer mu.Unlock()
	if len(names) < 2 {
		t.Fatalf("churn toggled %v", names)
	}
}
