package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/portscope/internal/demo"
	"github.com/betulaydurmuss/portscope/internal/risk"
	"github.com/betulaydurmuss/portscope/internal/scan"
	"github.com/betulaydurmuss/portscope/internal/store"
	"github.com/betulaydurmuss/portscope/internal/target"
)

func setup(t *testing.T, token string) (*httptest.Server, *store.Store, store.Plan) {
	t.Helper()
	lab, err := demo.Start("ssh-old", "redis-open", "http-nginx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lab.Close)
	o := scan.Defaults()
	o.Rate, o.Timeout, o.BannerWait = 0, 3*time.Second, 300*time.Millisecond
	plan := store.Plan{Hosts: []target.Host{{Addr: netip.MustParseAddr("127.0.0.1")}}, Targets: []string{"127.0.0.1"}, Ports: lab.Ports(), PortSpec: "lab", Options: o}
	st := store.New(nil, "")
	if _, err := st.Run(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	srv := New(Options{Store: st, Token: token, Heartbeat: 20 * time.Millisecond, Meta: Meta{Version: "test"},
		ScanNow: func(ctx context.Context) error { _, err := st.Run(ctx, plan); return err }})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return ts, st, plan
}

func get(t *testing.T, url string, v any) *http.Response {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if v != nil && res.StatusCode == http.StatusOK {
		if err := json.NewDecoder(res.Body).Decode(v); err != nil {
			t.Fatal(err)
		}
	}
	return res
}

func TestAPI(t *testing.T) {
	ts, _, plan := setup(t, "")
	var sum struct {
		Open  int `json:"open"`
		Score int `json:"score"`
		Last  struct {
			Findings []risk.Finding `json:"findings"`
		} `json:"last"`
	}
	res := get(t, ts.URL+"/api/summary", &sum)
	if res.StatusCode != 200 || sum.Open != 3 || sum.Score == 0 || sum.Last.Findings[0].Rule != "redis-noauth" {
		t.Fatalf("summary %+v", sum)
	}
	if !strings.Contains(res.Header.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatal("csp")
	}
	var scans []ScanInfo
	get(t, ts.URL+"/api/scans", &scans)
	if len(scans) != 1 || scans[0].Open != 3 {
		t.Fatalf("scans %+v", scans)
	}
	if res := get(t, ts.URL+"/api/scans/1", nil); res.StatusCode != 200 {
		t.Fatal("scan 1")
	}
	for path, code := range map[string]int{"/api/scans/9": 404, "/api/scans/x": 400, "/api/port?host=127.0.0.1": 400, "/api/port?host=127.0.0.1&port=1": 404} {
		if res := get(t, ts.URL+path, nil); res.StatusCode != code {
			t.Errorf("%s: %d", path, res.StatusCode)
		}
	}
	var port struct {
		Result   scan.Result    `json:"result"`
		Findings []risk.Finding `json:"findings"`
		Seen     []Sighting     `json:"seen"`
	}
	get(t, fmt.Sprintf("%s/api/port?host=127.0.0.1&port=%d", ts.URL, plan.Ports[0]), &port)
	if port.Result.State != scan.Open || len(port.Seen) != 1 {
		t.Fatalf("port %+v", port)
	}
	var rules struct {
		Rules []any `json:"rules"`
	}
	get(t, ts.URL+"/api/rules", &rules)
	if len(rules.Rules) != len(risk.Rules) {
		t.Fatal("rules")
	}
}

func TestScanNowNeedsHeader(t *testing.T) {
	ts, st, _ := setup(t, "")
	res, err := http.Post(ts.URL+"/api/scan", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("without header: %d", res.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/scan", nil)
	req.Header.Set("X-Portscope", "1")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != 202 {
		t.Fatalf("with header: %d", res.StatusCode)
	}
	deadline := time.Now().Add(10 * time.Second)
	for len(st.Scans()) < 2 {
		if time.Now().After(deadline) {
			t.Fatal("on-demand scan never finished")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestTokenGuard(t *testing.T) {
	ts, _, _ := setup(t, "s3cret")
	if res := get(t, ts.URL+"/api/summary", nil); res.StatusCode != 401 {
		t.Fatalf("no token %d", res.StatusCode)
	}
	if res := get(t, ts.URL+"/api/summary?token=s3cret", nil); res.StatusCode != 200 {
		t.Fatalf("query token %d", res.StatusCode)
	}
	if res := get(t, ts.URL+"/healthz", nil); res.StatusCode != 200 {
		t.Fatal("healthz")
	}
	for _, p := range []string{"/", "/app.js", "/viz.js", "/styles.css", "/favicon.svg"} {
		if res := get(t, ts.URL+p, nil); res.StatusCode != 200 {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
}

func TestStream(t *testing.T) {
	ts, st, plan := setup(t, "")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/stream", nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	want := []string{"event: hello", "event: start", "event: found", "event: done"}
	for sc.Scan() && len(want) > 0 {
		if sc.Text() == want[0] {
			if want[0] == "event: hello" {
				go func() { _, _ = st.Run(context.Background(), plan) }()
			}
			want = want[1:]
		}
	}
	if len(want) > 0 {
		t.Fatalf("missing %v", want)
	}
}
