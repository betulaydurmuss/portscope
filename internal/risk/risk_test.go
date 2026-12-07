package risk

import (
	"encoding/json"
	"testing"

	"github.com/betulaydurmuss/portscope/internal/fingerprint"
	"github.com/betulaydurmuss/portscope/internal/scan"
)

func open(port int, m fingerprint.Match) scan.Result {
	return scan.Result{Host: "127.0.0.1", Port: port, State: scan.Open, Match: m}
}

func rules(fs []Finding, port int) map[string]Severity {
	out := map[string]Severity{}
	for _, f := range fs {
		if f.Port == port {
			out[f.Rule] = f.Severity
		}
	}
	return out
}

func TestAssess(t *testing.T) {
	fs := Assess([]scan.Result{
		open(1, fingerprint.Match{Service: "redis", Product: "Redis", Auth: "none"}),
		open(2, fingerprint.Match{Service: "ssh", Product: "OpenSSH", Version: "7.4"}),
		open(3, fingerprint.Match{Service: "ssh", Product: "OpenSSH", Version: "9.6p1"}),
		open(4, fingerprint.Match{Service: "http", Product: "nginx", Version: "1.18.0"}),
		open(5, fingerprint.Match{Service: "telnet"}),
		open(6, fingerprint.Match{Service: "unknown", Info: "silent"}),
		open(7, fingerprint.Match{Service: "mysql", Product: "MySQL", Version: "5.7.33"}),
		open(8, fingerprint.Match{Service: "redis", Product: "Redis", Auth: "required"}),
		{Host: "127.0.0.1", Port: 9, State: scan.Closed},
	})
	cases := map[int]map[string]Severity{
		1: {"redis-noauth": Critical},
		2: {"ssh-outdated": Medium, "ssh-exposed": Low},
		3: {"ssh-exposed": Low},
		4: {"version-disclosure": Low},
		5: {"telnet": High},
		6: {"unidentified": Info},
		7: {"database": High, "version-disclosure": Low},
		8: {"redis-auth": Low},
		9: {},
	}
	for port, want := range cases {
		got := rules(fs, port)
		if len(got) != len(want) {
			t.Errorf("port %d: got %v want %v", port, got, want)
			continue
		}
		for r, s := range want {
			if got[r] != s {
				t.Errorf("port %d rule %s: got %v want %v", port, r, got[r], s)
			}
		}
	}
	if fs[0].Rule != "redis-noauth" || fs[len(fs)-1].Severity != Info {
		t.Fatal("findings must be worst first")
	}
	seen := map[string]bool{}
	for _, f := range fs {
		if seen[f.ID] {
			t.Fatalf("duplicate id %s", f.ID)
		}
		seen[f.ID] = true
		if f.Fix == "" {
			t.Errorf("%s has no fix", f.Rule)
		}
	}
}

func TestScore(t *testing.T) {
	if Score(nil) != 0 || Score([]Finding{{Severity: Critical}, {Severity: Critical}, {Severity: Critical}}) != 100 {
		t.Fatal("score bounds")
	}
}

func TestSeverityJSON(t *testing.T) {
	b, _ := json.Marshal(Medium)
	var s Severity
	if string(b) != `"medium"` || json.Unmarshal([]byte(`"HIGH"`), &s) != nil || s != High {
		t.Fatal("text round trip")
	}
}
