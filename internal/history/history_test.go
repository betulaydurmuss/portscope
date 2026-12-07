package history

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/betulaydurmuss/portscope/internal/fingerprint"
	"github.com/betulaydurmuss/portscope/internal/scan"
)

func r(port int, product, version string) scan.Result {
	return scan.Result{Host: "127.0.0.1", Port: port, State: scan.Open, Match: fingerprint.Match{Service: "x", Product: product, Version: version}}
}

func TestDiff(t *testing.T) {
	prev := []scan.Result{r(22, "OpenSSH", "7.4"), r(80, "nginx", "1.18.0"), r(6379, "Redis", "")}
	cur := []scan.Result{r(22, "OpenSSH", "9.6"), r(80, "nginx", "1.18.0"), r(8080, "Jetty", "")}
	all := func(string, int) bool { return true }
	cs := Diff(prev, cur, all)
	got := map[int]ChangeKind{}
	for _, c := range cs {
		got[c.Port] = c.Kind
	}
	if len(cs) != 3 || got[22] != Changed || got[6379] != Gone || got[8080] != Opened {
		t.Fatalf("%+v", cs)
	}
	only22 := func(_ string, p int) bool { return p == 22 }
	for _, c := range Diff(prev, cur, only22) {
		if c.Kind == Gone {
			t.Fatal("a port the new scan did not probe cannot be closed")
		}
	}
}

func TestDiffAuthChange(t *testing.T) {
	a, b := r(6379, "Redis", ""), r(6379, "Redis", "")
	a.Match.Auth, b.Match.Auth = "required", "none"
	if cs := Diff([]scan.Result{a}, []scan.Result{b}, nil); len(cs) != 1 || cs[0].Kind != Changed {
		t.Fatalf("auth change missed: %+v", cs)
	}
}

func TestAddKeepsBound(t *testing.T) {
	h := &History{}
	for range Keep + 5 {
		h.Add(Scan{})
	}
	last, _ := h.Last()
	if len(h.Scans) != Keep || last.ID != Keep+5 || h.Scans[0].ID != 6 {
		t.Fatalf("len %d last %d first %d", len(h.Scans), last.ID, h.Scans[0].ID)
	}
}

func TestSaveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	h, err := Load(path)
	if err != nil || len(h.Scans) != 0 {
		t.Fatal("missing file must load empty")
	}
	h.Add(Scan{Ports: "top", Open: []scan.Result{r(22, "OpenSSH", "9.6")}})
	if err := h.Save(path); err != nil {
		t.Fatal(err)
	}
	back, err := Load(path)
	if err != nil || len(back.Scans) != 1 || back.Scans[0].Open[0].Match.Product != "OpenSSH" {
		t.Fatalf("%+v %v", back, err)
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("corrupt file accepted")
	}
}
