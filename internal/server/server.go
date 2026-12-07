// Package server hosts the panel: a JSON API, a server-sent event stream
// and the embedded single-page UI.
package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/betulaydurmuss/portscope/internal/attack"
	"github.com/betulaydurmuss/portscope/internal/history"
	"github.com/betulaydurmuss/portscope/internal/report"
	"github.com/betulaydurmuss/portscope/internal/risk"
	"github.com/betulaydurmuss/portscope/internal/scan"
	"github.com/betulaydurmuss/portscope/internal/store"
)

// Meta describes the running instance to the panel.
type Meta struct {
	Version     string        `json:"version"`
	Started     time.Time     `json:"started"`
	Mode        string        `json:"mode"`
	Targets     []string      `json:"targets"`
	Ports       string        `json:"ports"`
	Interval    time.Duration `json:"interval"`
	AllowRemote bool          `json:"allow_remote"`
	Rate        int           `json:"rate"`
	Lab         any           `json:"lab,omitempty"`
}

// Options configure New.
type Options struct {
	Store *store.Store
	Log   *slog.Logger
	// Token, when set, must accompany every API request as a bearer token
	// or a token query parameter.
	Token string
	Meta  Meta
	// ScanNow starts a scan on request; nil disables POST /api/scan.
	ScanNow   func(ctx context.Context) error
	Heartbeat time.Duration
}

// Server is an http.Handler.
type Server struct {
	opt Options
	mux *http.ServeMux
}

// New wires the routes.
func New(opt Options) *Server {
	if opt.Heartbeat <= 0 {
		opt.Heartbeat = 15 * time.Second
	}
	s := &Server{opt: opt, mux: http.NewServeMux()}
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	s.mux.Handle("GET /api/meta", s.guard(s.meta))
	s.mux.Handle("GET /api/summary", s.guard(s.summary))
	s.mux.Handle("GET /api/live", s.guard(s.live))
	s.mux.Handle("GET /api/scans", s.guard(s.scans))
	s.mux.Handle("GET /api/scans/{id}", s.guard(s.scan))
	s.mux.Handle("GET /api/port", s.guard(s.port))
	s.mux.Handle("GET /api/rules", s.guard(s.rules))
	s.mux.Handle("POST /api/scan", s.guard(s.scanNow))
	s.mux.Handle("GET /api/stream", s.guard(s.stream))
	s.mux.Handle("GET /", uiHandler())
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	start := time.Now()
	s.mux.ServeHTTP(w, r)
	if s.opt.Log != nil && r.URL.Path != "/api/stream" {
		s.opt.Log.Debug("http", "method", r.Method, "path", r.URL.Path, "took", time.Since(start))
	}
}

func (s *Server) guard(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.opt.Token != "" {
			got := r.URL.Query().Get("token")
			if v, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
				got = v
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.opt.Token)) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="portscope"`)
				writeError(w, http.StatusUnauthorized, "missing or wrong token")
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		h(w, r)
	})
}

func (s *Server) meta(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.opt.Meta)
}

func (s *Server) summary(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, report.Build(s.opt.Store.Scans()))
}

func (s *Server) live(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.opt.Store.Live())
}

// ScanInfo is a scan without its port and finding lists.
type ScanInfo struct {
	ID       int       `json:"id"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Probed   int       `json:"probed"`
	Open     int       `json:"open"`
	Closed   int       `json:"closed"`
	Filtered int       `json:"filtered"`
	Findings int       `json:"findings"`
	Score    int       `json:"score"`
	Changes  int       `json:"changes"`
}

func (s *Server) scans(w http.ResponseWriter, _ *http.Request) {
	all := s.opt.Store.Scans()
	out := make([]ScanInfo, 0, len(all))
	for i := len(all) - 1; i >= 0; i-- {
		sc := all[i]
		out = append(out, ScanInfo{sc.ID, sc.Started, sc.Finished, sc.Probed, len(sc.Open), sc.Closed, sc.Filtered, len(sc.Findings), sc.Score, len(sc.Changes)})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) scan(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "id must be a number")
		return
	}
	sc, ok := s.opt.Store.Scan(id)
	if !ok {
		writeError(w, http.StatusNotFound, "no such scan")
		return
	}
	writeJSON(w, http.StatusOK, sc)
}

// Sighting is a port's state in one scan.
type Sighting struct {
	Scan  int        `json:"scan"`
	At    time.Time  `json:"at"`
	State scan.State `json:"state"`
	Label string     `json:"label,omitempty"`
}

// port returns the latest view of host:port, its findings and how it
// looked in every scan.
func (s *Server) port(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	p, err := strconv.Atoi(r.URL.Query().Get("port"))
	if err != nil || host == "" {
		writeError(w, http.StatusBadRequest, "host and port are required")
		return
	}
	var (
		latest   *scan.Result
		findings = []risk.Finding{}
		seen     = []Sighting{}
		changes  = []history.Change{}
	)
	for _, sc := range s.opt.Store.Scans() {
		st := Sighting{Scan: sc.ID, At: sc.Finished, State: scan.Closed}
		for _, res := range sc.Open {
			if res.Host == host && res.Port == p {
				res := res
				latest = &res
				st.State, st.Label = scan.Open, res.Match.Label()
			}
		}
		seen = append(seen, st)
		for _, c := range sc.Changes {
			if c.Host == host && c.Port == p {
				changes = append(changes, c)
			}
		}
	}
	if latest == nil {
		writeError(w, http.StatusNotFound, "port never seen open")
		return
	}
	if all := s.opt.Store.Scans(); len(all) > 0 {
		for _, f := range all[len(all)-1].Findings {
			if f.Host == host && f.Port == p {
				findings = append(findings, f)
			}
		}
	}
	writeJSON(w, http.StatusOK, struct {
		Result   scan.Result      `json:"result"`
		Findings []risk.Finding   `json:"findings"`
		Seen     []Sighting       `json:"seen"`
		Changes  []history.Change `json:"changes"`
	}{*latest, findings, seen, changes})
}

func (s *Server) rules(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, struct {
		Rules      []risk.Rule        `json:"rules"`
		Tactics    []string           `json:"tactics"`
		Techniques []attack.Technique `json:"techniques"`
	}{risk.Rules, attack.Tactics, attack.All()})
}

// scanNow starts a scan. It requires a custom header so a page on another
// origin cannot trigger it with a plain form or fetch.
func (s *Server) scanNow(w http.ResponseWriter, r *http.Request) {
	if s.opt.ScanNow == nil {
		writeError(w, http.StatusNotFound, "on-demand scans are disabled")
		return
	}
	if r.Header.Get("X-Portscope") != "1" {
		writeError(w, http.StatusForbidden, "missing X-Portscope header")
		return
	}
	if s.opt.Store.Live().Running {
		writeError(w, http.StatusConflict, store.ErrBusy.Error())
		return
	}
	go func() {
		if err := s.opt.ScanNow(context.WithoutCancel(r.Context())); err != nil && !errors.Is(err, store.ErrBusy) && s.opt.Log != nil {
			s.opt.Log.Error("on-demand scan failed", "err", err)
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "started"})
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no")

	events, cancel := s.opt.Store.Subscribe()
	defer cancel()
	live := s.opt.Store.Live()
	live.Found = nil
	if err := sse(w, "hello", live); err != nil {
		return
	}
	fl.Flush()

	beat := time.NewTicker(s.opt.Heartbeat)
	defer beat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-beat.C:
			if _, err := fmt.Fprint(w, ": beat\n\n"); err != nil {
				return
			}
		case e, ok := <-events:
			if !ok {
				return
			}
			if err := sse(w, e.Type, e); err != nil {
				return
			}
		}
		fl.Flush()
	}
}

func sse(w http.ResponseWriter, event string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
	return err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
