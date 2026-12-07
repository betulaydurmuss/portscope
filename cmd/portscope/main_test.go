package main

import (
	"bytes"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/betulaydurmuss/portscope/internal/demo"
)

func TestScanLab(t *testing.T) {
	l, err := demo.Start("redis-open", "ssh-old")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ps := l.Ports()
	spec := fmt.Sprintf("%d,%d", ps[0], ps[1])
	state := filepath.Join(t.TempDir(), "state.json")
	var out, errb bytes.Buffer
	args := []string{"scan", "-p", spec, "-rate", "0", "-timeout", "3s", "-wait", "300ms", "-state", state, "-fail-on", "critical", "127.0.0.1"}
	if code := run(args, &out, &errb); code != 1 {
		t.Fatalf("open redis should fail the critical gate, got %d: %s", code, errb.String())
	}
	for _, want := range []string{"redis", "OpenSSH 7.4", "Redis answers without authentication", "T1210"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if _, err := l.Toggle("redis-open"); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run(args[:len(args)-3], &out, &errb); code != 0 {
		t.Fatalf("second scan: %d %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "change: 127.0.0.1:") || !strings.Contains(out.String(), "closed") {
		t.Fatalf("closure not reported:\n%s", out.String())
	}
}

func TestRemoteRefused(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"scan", "-p", "80", "192.0.2.1"}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "allow-remote") {
		t.Fatalf("remote target without flag: %d %s", code, errb.String())
	}
}

func TestFlagValidation(t *testing.T) {
	var out, errb bytes.Buffer
	for _, args := range [][]string{
		{"scan", "-concurrency", "0"},
		{"scan", "-rate", "999999"},
		{"scan", "-timeout", "1ms"},
		{"scan", "-p", "70000"},
	} {
		if code := run(args, &out, &errb); code != 1 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	if code := run(nil, &out, &errb); code != 2 || !strings.Contains(errb.String(), "authorized") {
		t.Fatal("usage must carry the authorization note")
	}
	out.Reset()
	if code := run([]string{"rules"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "redis-noauth") {
		t.Fatal("rules")
	}
}

func TestGuardAddr(t *testing.T) {
	for _, c := range []struct {
		addr string
		any  bool
		ok   bool
	}{
		{"127.0.0.1:8743", false, true}, {"[::1]:8743", false, true}, {"0.0.0.0:8743", false, false},
		{":8743", false, false}, {"0.0.0.0:8743", true, true}, {"x", true, false},
	} {
		if err := guardAddr(c.addr, c.any); (err == nil) != c.ok {
			t.Errorf("guardAddr(%q, %v) = %v", c.addr, c.any, err)
		}
	}
}
