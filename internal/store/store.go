// Package store runs scans one at a time, tracks the one in flight,
// keeps the history and tells subscribers as ports turn up.
package store

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/betulaydurmuss/portscope/internal/history"
	"github.com/betulaydurmuss/portscope/internal/risk"
	"github.com/betulaydurmuss/portscope/internal/scan"
	"github.com/betulaydurmuss/portscope/internal/target"
)

// Plan is what to scan and how.
type Plan struct {
	Hosts    []target.Host `json:"-"`
	Targets  []string      `json:"targets"`
	Ports    []int         `json:"-"`
	PortSpec string        `json:"ports"`
	Options  scan.Options  `json:"-"`
}

// Live is the state of the scan in flight, or of the last one.
type Live struct {
	Running  bool          `json:"running"`
	ID       int           `json:"id"`
	Started  time.Time     `json:"started"`
	Total    int           `json:"total"`
	Done     int           `json:"done"`
	Open     int           `json:"open"`
	Closed   int           `json:"closed"`
	Filtered int           `json:"filtered"`
	Found    []scan.Result `json:"found"`
}

// Event is pushed to subscribers.
type Event struct {
	Type   string        `json:"type"` // start, found, progress, done
	Live   *Live         `json:"live,omitempty"`
	Result *scan.Result  `json:"result,omitempty"`
	Scan   *history.Scan `json:"scan,omitempty"`
}

// ErrBusy is returned when a scan is already running.
var ErrBusy = errors.New("a scan is already running")

// Store is safe for concurrent use.
type Store struct {
	mu   sync.RWMutex
	hist *history.History
	path string
	live Live
	busy bool
	subs map[chan Event]struct{}
	now  func() time.Time
}

// New wraps a history; path, when set, is where it is saved after each
// scan.
func New(h *history.History, path string) *Store {
	if h == nil {
		h = &history.History{}
	}
	return &Store{hist: h, path: path, subs: map[chan Event]struct{}{}, now: time.Now}
}

// Run performs one scan, records it and returns it.
func (s *Store) Run(ctx context.Context, p Plan) (history.Scan, error) {
	s.mu.Lock()
	if s.busy {
		s.mu.Unlock()
		return history.Scan{}, ErrBusy
	}
	s.busy = true
	next := 1
	if last, ok := s.hist.Last(); ok {
		next = last.ID + 1
	}
	started := s.now().UTC()
	s.live = Live{Running: true, ID: next, Started: started, Total: len(p.Hosts) * len(p.Ports), Found: []scan.Result{}}
	start := s.live
	s.mu.Unlock()
	s.broadcast(Event{Type: "start", Live: &start})

	var lastTick time.Time
	err := scan.Run(ctx, p.Hosts, p.Ports, p.Options, func(r scan.Result) {
		s.mu.Lock()
		s.live.Done++
		switch r.State {
		case scan.Open:
			s.live.Open++
			s.live.Found = append(s.live.Found, r)
		case scan.Closed:
			s.live.Closed++
		default:
			s.live.Filtered++
		}
		tick := time.Since(lastTick) > 250*time.Millisecond || s.live.Done == s.live.Total
		if tick {
			lastTick = time.Now()
		}
		snap := s.live
		snap.Found = nil
		s.mu.Unlock()
		if r.State == scan.Open {
			r := r
			s.broadcast(Event{Type: "found", Result: &r, Live: &snap})
		} else if tick {
			s.broadcast(Event{Type: "progress", Live: &snap})
		}
	})

	s.mu.Lock()
	found := append([]scan.Result(nil), s.live.Found...)
	sort.Slice(found, func(i, j int) bool {
		if found[i].Host != found[j].Host {
			return found[i].Host < found[j].Host
		}
		return found[i].Port < found[j].Port
	})
	rec := history.Scan{
		Started: started, Finished: s.now().UTC(), Targets: p.Targets, Ports: p.PortSpec,
		Probed: s.live.Done, Closed: s.live.Closed, Filtered: s.live.Filtered, Open: found,
	}
	rec.Findings = risk.Assess(found)
	rec.Score = risk.Score(rec.Findings)
	if prev, ok := s.hist.Last(); ok {
		probed := map[int]bool{}
		for _, port := range p.Ports {
			probed[port] = true
		}
		hosts := map[string]bool{}
		for _, h := range p.Hosts {
			hosts[h.Addr.String()] = true
		}
		rec.Changes = history.Diff(prev.Open, found, func(h string, port int) bool { return hosts[h] && probed[port] })
	}
	if err != nil {
		rec.Changes = nil // an interrupted scan says nothing about closures
	}
	rec = s.hist.Add(rec)
	s.live.Running = false
	s.busy = false
	var saveErr error
	if s.path != "" {
		saveErr = s.hist.Save(s.path)
	}
	s.mu.Unlock()
	s.broadcast(Event{Type: "done", Scan: &rec})
	if err != nil {
		return rec, err
	}
	return rec, saveErr
}

// Loop scans now and then every interval until ctx ends. Errors go to
// onErr.
func (s *Store) Loop(ctx context.Context, plan func() Plan, every time.Duration, onErr func(error)) {
	for {
		if _, err := s.Run(ctx, plan()); err != nil && onErr != nil && ctx.Err() == nil {
			onErr(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// Live returns the scan in flight (or the last one), with its open ports.
func (s *Store) Live() Live {
	s.mu.RLock()
	defer s.mu.RUnlock()
	l := s.live
	l.Found = append([]scan.Result(nil), s.live.Found...)
	return l
}

// Scans returns a copy of the history, oldest first.
func (s *Store) Scans() []history.Scan {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]history.Scan(nil), s.hist.Scans...)
}

// Scan returns one scan by ID.
func (s *Store) Scan(id int) (history.Scan, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, sc := range s.hist.Scans {
		if sc.ID == id {
			return sc, true
		}
	}
	return history.Scan{}, false
}

// Subscribe returns a channel of events and a function that ends it.
func (s *Store) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, 256)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.subs, ch)
			s.mu.Unlock()
			close(ch)
		})
	}
}

func (s *Store) broadcast(e Event) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for ch := range s.subs {
		select {
		case ch <- e:
		default: // a slow client misses an event rather than stalling the scan
		}
	}
}
