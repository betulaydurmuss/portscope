// Package history keeps finished scans and says what changed between
// them: a port that opened, one that closed, a service that changed.
package history

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"time"

	"github.com/betulaydurmuss/portscope/internal/risk"
	"github.com/betulaydurmuss/portscope/internal/scan"
)

// Scan is one finished run.
type Scan struct {
	ID       int            `json:"id"`
	Started  time.Time      `json:"started"`
	Finished time.Time      `json:"finished"`
	Targets  []string       `json:"targets"`
	Ports    string         `json:"ports"`
	Probed   int            `json:"probed"`
	Closed   int            `json:"closed"`
	Filtered int            `json:"filtered"`
	Open     []scan.Result  `json:"open"`
	Findings []risk.Finding `json:"findings"`
	Score    int            `json:"score"`
	Changes  []Change       `json:"changes"`
}

// ChangeKind classifies a difference between two scans.
type ChangeKind string

// Change kinds.
const (
	Opened  ChangeKind = "opened"
	Gone    ChangeKind = "closed"
	Changed ChangeKind = "changed"
)

// Change is one difference.
type Change struct {
	Kind   ChangeKind   `json:"kind"`
	Host   string       `json:"host"`
	Port   int          `json:"port"`
	Before *scan.Result `json:"before,omitempty"`
	After  *scan.Result `json:"after,omitempty"`
}

// Diff compares the open ports of two scans. A port only counts as
// closed if the newer scan covered it; Diff cannot know that, so callers
// pass the ports the newer scan probed.
func Diff(prev, cur []scan.Result, probed func(host string, port int) bool) []Change {
	key := func(r scan.Result) string { return fmt.Sprintf("%s|%d", r.Host, r.Port) }
	before := map[string]scan.Result{}
	for _, r := range prev {
		before[key(r)] = r
	}
	var out []Change
	seen := map[string]bool{}
	for _, r := range cur {
		k := key(r)
		seen[k] = true
		r := r
		b, ok := before[k]
		switch {
		case !ok:
			out = append(out, Change{Kind: Opened, Host: r.Host, Port: r.Port, After: &r})
		case b.Match.Label() != r.Match.Label() || b.Match.Auth != r.Match.Auth:
			out = append(out, Change{Kind: Changed, Host: r.Host, Port: r.Port, Before: &b, After: &r})
		}
	}
	for _, b := range prev {
		b := b
		if !seen[key(b)] && (probed == nil || probed(b.Host, b.Port)) {
			out = append(out, Change{Kind: Gone, Host: b.Host, Port: b.Port, Before: &b})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].Port < out[j].Port
	})
	return out
}

// Keep bounds how many scans a history holds.
const Keep = 100

// History is an ordered list of scans, oldest first.
type History struct {
	Scans []Scan `json:"scans"`
}

// Add appends a scan, numbering it and dropping the oldest beyond Keep.
func (h *History) Add(s Scan) Scan {
	s.ID = 1
	if n := len(h.Scans); n > 0 {
		s.ID = h.Scans[n-1].ID + 1
	}
	h.Scans = append(h.Scans, s)
	if over := len(h.Scans) - Keep; over > 0 {
		h.Scans = append(h.Scans[:0:0], h.Scans[over:]...)
	}
	return s
}

// Last returns the newest scan.
func (h *History) Last() (Scan, bool) {
	if len(h.Scans) == 0 {
		return Scan{}, false
	}
	return h.Scans[len(h.Scans)-1], true
}

// Load reads a history file; a missing file is an empty history.
func Load(path string) (*History, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the operator names the state file
	if errors.Is(err, fs.ErrNotExist) {
		return &History{}, nil
	}
	if err != nil {
		return nil, err
	}
	var h History
	if err := json.Unmarshal(data, &h); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &h, nil
}

// Save writes the history with owner-only permissions, via a temporary
// file so a crash never leaves half a file.
func (h *History) Save(path string) error {
	data, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
