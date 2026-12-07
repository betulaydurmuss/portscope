// Package report summarises scans for the panel and renders one scan as
// a table, JSON or Markdown.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/betulaydurmuss/portscope/internal/attack"
	"github.com/betulaydurmuss/portscope/internal/history"
	"github.com/betulaydurmuss/portscope/internal/risk"
)

// Summary is the panel's overview of the latest scan and the trend.
type Summary struct {
	Scans      int            `json:"scans"`
	Last       *history.Scan  `json:"last,omitempty"`
	Hosts      int            `json:"hosts"`
	Open       int            `json:"open"`
	Score      int            `json:"score"`
	BySeverity map[string]int `json:"by_severity"`
	Services   []Count        `json:"services"`
	Trend      []Point        `json:"trend"`
	Techniques []TechniqueHit `json:"techniques"`
	Rules      []Count        `json:"rules"`
}

// Count is a name with a tally.
type Count struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Point is one scan on the trend line.
type Point struct {
	ID       int       `json:"id"`
	At       time.Time `json:"at"`
	Open     int       `json:"open"`
	Score    int       `json:"score"`
	Findings int       `json:"findings"`
	Changes  int       `json:"changes"`
	Seconds  float64   `json:"seconds"`
}

// TechniqueHit counts findings per ATT&CK technique.
type TechniqueHit struct {
	attack.Technique
	Count    int    `json:"count"`
	Severity string `json:"severity,omitempty"`
}

// Build summarises a history, newest scan as the headline.
func Build(scans []history.Scan) Summary {
	s := Summary{Scans: len(scans), BySeverity: map[string]int{}}
	for _, sc := range scans {
		s.Trend = append(s.Trend, Point{ID: sc.ID, At: sc.Finished, Open: len(sc.Open), Score: sc.Score,
			Findings: len(sc.Findings), Changes: len(sc.Changes), Seconds: sc.Finished.Sub(sc.Started).Seconds()})
	}
	hits := map[string]*TechniqueHit{}
	if len(scans) > 0 {
		last := scans[len(scans)-1]
		s.Last = &last
		s.Open, s.Score = len(last.Open), last.Score
		hosts, services, rules := map[string]bool{}, map[string]int{}, map[string]int{}
		for _, r := range last.Open {
			hosts[r.Host] = true
			services[r.Match.Service]++
		}
		for _, f := range last.Findings {
			s.BySeverity[f.Severity.String()]++
			rules[f.Rule]++
			if f.Technique == nil {
				continue
			}
			h := hits[f.Technique.ID]
			if h == nil {
				h = &TechniqueHit{Technique: *f.Technique}
				hits[f.Technique.ID] = h
			}
			h.Count++
			if h.Severity == "" || rank(h.Severity) < f.Severity {
				h.Severity = f.Severity.String()
			}
		}
		s.Hosts = len(hosts)
		s.Services, s.Rules = counts(services), counts(rules)
	}
	for _, t := range attack.All() {
		if h := hits[t.ID]; h != nil {
			s.Techniques = append(s.Techniques, *h)
		} else {
			s.Techniques = append(s.Techniques, TechniqueHit{Technique: t})
		}
	}
	return s
}

func rank(name string) risk.Severity {
	v, _ := risk.ParseSeverity(name)
	return v
}

func counts(m map[string]int) []Count {
	out := make([]Count, 0, len(m))
	for k, v := range m {
		out = append(out, Count{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Formats lists the output formats Render accepts.
var Formats = []string{"table", "json", "markdown"}

// Render writes one scan in the named format.
func Render(w io.Writer, format string, sc history.Scan) error {
	switch format {
	case "table", "":
		return table(w, sc)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(sc)
	case "markdown", "md":
		return markdown(w, sc)
	default:
		return fmt.Errorf("unknown format %q (want %s)", format, strings.Join(Formats, ", "))
	}
}

func table(w io.Writer, sc history.Scan) error {
	b := &errWriter{w: w}
	b.printf("portscope: %s, ports %s, %d probes in %s\n", strings.Join(sc.Targets, " "), sc.Ports, sc.Probed,
		sc.Finished.Sub(sc.Started).Round(10*time.Millisecond))
	b.printf("open %d  closed %d  filtered %d  risk %d/100\n\n", len(sc.Open), sc.Closed, sc.Filtered, sc.Score)
	if len(sc.Open) == 0 {
		b.printf("no open ports\n")
		return b.err
	}
	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "HOST\tPORT\tSERVICE\tSOFTWARE\tRTT\tBANNER")
	for _, r := range sc.Open {
		banner := r.Banner
		if len(banner) > 48 {
			banner = banner[:47] + "…"
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%.1fms\t%s\n", r.Host, r.Port, r.Match.Service, r.Match.Label(), r.RTT, banner)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if len(sc.Findings) > 0 {
		b.printf("\n")
		tw = tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "SEVERITY\tPORT\tFINDING\tTECHNIQUE")
		for _, f := range sc.Findings {
			tech := "-"
			if f.Technique != nil {
				tech = f.Technique.ID
			}
			fmt.Fprintf(tw, "%s\t%s:%d\t%s\t%s\n", strings.ToUpper(f.Severity.String()), f.Host, f.Port, f.Title, tech)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	for _, c := range sc.Changes {
		b.printf("change: %s:%d %s\n", c.Host, c.Port, c.Kind)
	}
	return b.err
}

func markdown(w io.Writer, sc history.Scan) error {
	b := &errWriter{w: w}
	b.printf("# portscope report\n\nTargets: `%s`  \nPorts: `%s`  \nFinished: %s  \nRisk: **%d/100**\n\n",
		strings.Join(sc.Targets, " "), sc.Ports, sc.Finished.Format(time.RFC3339), sc.Score)
	b.printf("## Open ports\n\n")
	if len(sc.Open) == 0 {
		b.printf("None.\n")
	} else {
		b.printf("| Host | Port | Service | Software | Banner |\n|---|---:|---|---|---|\n")
		for _, r := range sc.Open {
			b.printf("| %s | %d | %s | %s | `%s` |\n", r.Host, r.Port, r.Match.Service, r.Match.Label(), strings.ReplaceAll(r.Banner, "|", `\|`))
		}
	}
	b.printf("\n## Findings\n\n")
	if len(sc.Findings) == 0 {
		b.printf("None.\n")
		return b.err
	}
	b.printf("| Severity | Port | Finding | Technique | Fix |\n|---|---|---|---|---|\n")
	for _, f := range sc.Findings {
		tech := "-"
		if f.Technique != nil {
			tech = fmt.Sprintf("[%s](%s)", f.Technique.ID, f.Technique.URL())
		}
		b.printf("| %s | %s:%d | %s | %s | %s |\n", f.Severity, f.Host, f.Port, f.Title, tech, f.Fix)
	}
	return b.err
}

type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	e.err = err
	return n, err
}

func (e *errWriter) printf(format string, args ...any) {
	_, _ = fmt.Fprintf(e, format, args...)
}
