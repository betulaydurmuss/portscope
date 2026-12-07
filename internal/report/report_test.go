package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/portscope/internal/fingerprint"
	"github.com/betulaydurmuss/portscope/internal/history"
	"github.com/betulaydurmuss/portscope/internal/risk"
	"github.com/betulaydurmuss/portscope/internal/scan"
)

var t0 = time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

func sample() history.Scan {
	open := []scan.Result{
		{Host: "127.0.0.1", Port: 6379, State: scan.Open, Banner: `+PONG\r\n`, Match: fingerprint.Match{Service: "redis", Product: "Redis", Auth: "none"}},
		{Host: "127.0.0.1", Port: 2222, State: scan.Open, Banner: `SSH-2.0-OpenSSH_7.4\r\n`, Match: fingerprint.Match{Service: "ssh", Product: "OpenSSH", Version: "7.4"}},
	}
	fs := risk.Assess(open)
	return history.Scan{ID: 3, Started: t0, Finished: t0.Add(2 * time.Second), Targets: []string{"127.0.0.1"}, Ports: "top",
		Probed: 70, Closed: 68, Open: open, Findings: fs, Score: risk.Score(fs)}
}

func TestBuild(t *testing.T) {
	s := Build([]history.Scan{{ID: 2, Started: t0, Finished: t0.Add(time.Second)}, sample()})
	if s.Scans != 2 || s.Open != 2 || s.Hosts != 1 || s.Score == 0 || s.BySeverity["critical"] != 1 {
		t.Fatalf("%+v", s)
	}
	if len(s.Trend) != 2 || s.Trend[1].Seconds != 2 {
		t.Fatalf("trend %+v", s.Trend)
	}
	var t1210 bool
	for _, h := range s.Techniques {
		t1210 = t1210 || (h.ID == "T1210" && h.Count == 1 && h.Severity == "critical")
	}
	if !t1210 {
		t.Fatalf("techniques %+v", s.Techniques)
	}
	if empty := Build(nil); empty.Last != nil || len(empty.Techniques) == 0 {
		t.Fatal("empty history")
	}
}

func TestRender(t *testing.T) {
	sc := sample()
	for _, f := range Formats {
		var buf bytes.Buffer
		if err := Render(&buf, f, sc); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), "6379") {
			t.Errorf("%s lacks the port:\n%s", f, buf.String())
		}
	}
	var buf bytes.Buffer
	_ = Render(&buf, "json", sc)
	var back history.Scan
	if json.Unmarshal(buf.Bytes(), &back) != nil || len(back.Findings) != len(sc.Findings) {
		t.Fatal("json round trip")
	}
	if Render(&buf, "xml", sc) == nil {
		t.Fatal("unknown format accepted")
	}
}
