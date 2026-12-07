package store

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/betulaydurmuss/portscope/internal/history"
	"github.com/betulaydurmuss/portscope/internal/scan"
	"github.com/betulaydurmuss/portscope/internal/target"
)

func listen(t *testing.T, banner string) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte(banner))
			_ = c.Close()
		}
	}()
	var once sync.Once
	stop := func() { once.Do(func() { _ = ln.Close() }) }
	t.Cleanup(stop)
	return ln.Addr().(*net.TCPAddr).Port, stop
}

func plan(ports ...int) Plan {
	o := scan.Defaults()
	o.Rate = 0
	o.Timeout = 3 * time.Second
	o.BannerWait = 300 * time.Millisecond
	return Plan{Hosts: []target.Host{{Addr: netip.MustParseAddr("127.0.0.1")}}, Targets: []string{"127.0.0.1"}, Ports: ports, Options: o}
}

func TestRunRecordsAndDiffs(t *testing.T) {
	ssh, _ := listen(t, "SSH-2.0-OpenSSH_7.4\r\n")
	ftp, stopFTP := listen(t, "220 (vsFTPd 3.0.3)\r\n")
	path := filepath.Join(t.TempDir(), "state.json")
	s := New(nil, path)
	ch, cancel := s.Subscribe()
	defer cancel()

	first, err := s.Run(context.Background(), plan(ssh, ftp))
	if err != nil {
		t.Fatal(err)
	}
	if first.ID != 1 || len(first.Open) != 2 || len(first.Findings) == 0 || first.Score == 0 || first.Changes != nil {
		t.Fatalf("first %+v", first)
	}
	var types []string
	for len(types) == 0 || types[len(types)-1] != "done" {
		types = append(types, (<-ch).Type)
	}
	if types[0] != "start" {
		t.Fatalf("events %v", types)
	}
	opens := 0
	for _, ty := range types {
		if ty == "found" {
			opens++
		}
	}
	if opens != 2 {
		t.Fatalf("open events %d in %v", opens, types)
	}

	stopFTP()
	second, err := s.Run(context.Background(), plan(ssh, ftp))
	if err != nil {
		t.Fatal(err)
	}
	if second.ID != 2 || len(second.Changes) != 1 || second.Changes[0].Kind != history.Gone || second.Changes[0].Port != ftp {
		t.Fatalf("second %+v", second.Changes)
	}
	h, err := history.Load(path)
	if err != nil || len(h.Scans) != 2 {
		t.Fatalf("state not saved: %v", err)
	}
	if l := s.Live(); l.Running || l.ID != 2 || l.Done != 2 {
		t.Fatalf("live %+v", l)
	}
	if _, ok := s.Scan(1); !ok || len(s.Scans()) != 2 {
		t.Fatal("lookup")
	}
}

func TestBusy(t *testing.T) {
	s := New(nil, "")
	s.busy = true
	if _, err := s.Run(context.Background(), plan(1)); !errors.Is(err, ErrBusy) {
		t.Fatalf("got %v", err)
	}
}

func TestLoop(t *testing.T) {
	p, _ := listen(t, "SSH-2.0-x\r\n")
	s := New(nil, "")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Loop(ctx, func() Plan { return plan(p) }, 10*time.Millisecond, nil); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for len(s.Scans()) < 2 {
		if time.Now().After(deadline) {
			t.Fatal("loop did not repeat")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
}
