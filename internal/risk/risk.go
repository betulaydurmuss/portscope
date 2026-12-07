// Package risk turns open ports into findings: services that should not
// face a network, or that tell a visitor more than they need to.
package risk

import (
	"fmt"
	"hash/fnv"
	"sort"

	"github.com/betulaydurmuss/portscope/internal/attack"
	"github.com/betulaydurmuss/portscope/internal/fingerprint"
	"github.com/betulaydurmuss/portscope/internal/scan"
)

// Finding is one concern about one open port.
type Finding struct {
	ID        string            `json:"id"`
	Rule      string            `json:"rule"`
	Title     string            `json:"title"`
	Severity  Severity          `json:"severity"`
	Technique *attack.Technique `json:"technique,omitempty"`
	Host      string            `json:"host"`
	Port      int               `json:"port"`
	Service   string            `json:"service"`
	Detail    string            `json:"detail"`
	Fix       string            `json:"fix"`
}

// Rule describes one check for documentation and the panel.
type Rule struct {
	Name      string   `json:"name"`
	Title     string   `json:"title"`
	Severity  Severity `json:"severity"`
	Technique string   `json:"technique,omitempty"`
	Describe  string   `json:"describe"`
	Fix       string   `json:"fix"`
	match     func(m fingerprint.Match) (string, bool)
}

// OldestSSH is the first OpenSSH release not flagged as outdated.
const OldestSSH = "8.8"

func is(service string) func(fingerprint.Match) (string, bool) {
	return func(m fingerprint.Match) (string, bool) { return m.Label(), m.Service == service }
}

// Rules are evaluated independently; one port can match several.
var Rules = []Rule{
	{Name: "redis-noauth", Title: "Redis answers without authentication", Severity: Critical, Technique: "T1210",
		Describe: "PING returned PONG with no credentials, so anyone who reaches the port can read, write and reconfigure the store.",
		Fix:      "Bind Redis to localhost or a private interface and set requirepass or ACL users.",
		match: func(m fingerprint.Match) (string, bool) {
			return "PING answered with PONG", m.Service == "redis" && m.Auth == "none"
		}},
	{Name: "memcached-open", Title: "memcached reachable", Severity: High, Technique: "T1210",
		Describe: "memcached has no authentication on its text protocol; exposed instances leak cached data and amplify UDP floods.",
		Fix:      "Listen on localhost only (-l 127.0.0.1) and disable UDP (-U 0).",
		match:    is("memcached")},
	{Name: "telnet", Title: "Telnet login exposed", Severity: High, Technique: "T1133",
		Describe: "Telnet sends credentials and sessions in clear text.",
		Fix:      "Disable telnetd; use SSH with keys.",
		match:    is("telnet")},
	{Name: "vnc", Title: "VNC reachable", Severity: High, Technique: "T1021.005",
		Describe: "Remote desktop over VNC is a common entry point and is often weakly protected.",
		Fix:      "Reach VNC through SSH or a VPN only.",
		match:    is("vnc")},
	{Name: "database", Title: "Database port reachable", Severity: High, Technique: "T1190",
		Describe: "A database answers network connections directly.",
		Fix:      "Bind the database to a private interface and firewall it to application hosts.",
		match:    is("mysql")},
	{Name: "ftp", Title: "FTP exposed", Severity: Medium, Technique: "T1133",
		Describe: "FTP authenticates in clear text.",
		Fix:      "Replace with SFTP or FTPS.",
		match:    is("ftp")},
	{Name: "ssh-outdated", Title: "Outdated OpenSSH", Severity: Medium, Technique: "T1021.004",
		Describe: "OpenSSH older than " + OldestSSH + " lacks years of security fixes.",
		Fix:      "Upgrade OpenSSH through the distribution's packages.",
		match: func(m fingerprint.Match) (string, bool) {
			return m.Label(), m.Service == "ssh" && m.Product == "OpenSSH" && m.Version != "" && fingerprint.VersionLess(m.Version, OldestSSH)
		}},
	{Name: "ssh-exposed", Title: "SSH open to password guessing", Severity: Low, Technique: "T1110",
		Describe: "Every reachable SSH server receives automated password guessing.",
		Fix:      "Allow keys only (PasswordAuthentication no) and rate-limit with a firewall or fail2ban.",
		match:    is("ssh")},
	{Name: "redis-auth", Title: "Redis reachable, password protected", Severity: Low, Technique: "T1110",
		Describe: "Redis asks for a password, but its AUTH command has no lockout.",
		Fix:      "Keep Redis off untrusted networks even with a password.",
		match: func(m fingerprint.Match) (string, bool) {
			return "NOAUTH on PING", m.Service == "redis" && m.Auth == "required"
		}},
	{Name: "version-disclosure", Title: "Banner discloses software version", Severity: Low, Technique: "T1592.002",
		Describe: "Exact versions let an attacker pick matching exploits without probing further.",
		Fix:      "Hide versions where the software allows it (server_tokens off, ServerTokens Prod).",
		match: func(m fingerprint.Match) (string, bool) {
			return m.Label(), m.Product != "" && m.Version != "" && m.Service != "ssh"
		}},
	{Name: "unidentified", Title: "Unidentified listener", Severity: Info,
		Describe: "Something accepts connections but did not identify itself.",
		Fix:      "Find the owning process (ss -ltnp) and confirm it should be listening.",
		match:    func(m fingerprint.Match) (string, bool) { return m.Info, !m.Known() }},
}

// Assess returns the findings for the open ports among results, worst
// first.
func Assess(results []scan.Result) []Finding {
	var out []Finding
	for _, r := range results {
		if r.State != scan.Open {
			continue
		}
		for _, rule := range Rules {
			detail, ok := rule.match(r.Match)
			if !ok {
				continue
			}
			f := Finding{Rule: rule.Name, Title: rule.Title, Severity: rule.Severity, Host: r.Host, Port: r.Port,
				Service: r.Match.Service, Detail: detail, Fix: rule.Fix}
			if rule.Technique != "" {
				t := attack.MustLookup(rule.Technique)
				f.Technique = &t
			}
			f.ID = id(f)
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].Port < out[j].Port
	})
	return out
}

func id(f Finding) string {
	h := fnv.New64a()
	fmt.Fprintf(h, "%s|%s|%d", f.Rule, f.Host, f.Port)
	return fmt.Sprintf("%016x", h.Sum64())[:10]
}

var weights = map[Severity]int{Low: 2, Medium: 8, High: 18, Critical: 35}

// Score folds findings into 0-100.
func Score(fs []Finding) int {
	total := 0
	for _, f := range fs {
		total += weights[f.Severity]
	}
	return min(total, 100)
}
