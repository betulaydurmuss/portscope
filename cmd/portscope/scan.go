package main

import (
	"context"
	"fmt"
	"io"
	"os/signal"
	"strings"
	"syscall"

	"github.com/betulaydurmuss/portscope/internal/history"
	"github.com/betulaydurmuss/portscope/internal/report"
	"github.com/betulaydurmuss/portscope/internal/risk"
	"github.com/betulaydurmuss/portscope/internal/store"
	"github.com/betulaydurmuss/portscope/internal/target"
)

func init() {
	register(command{"scan", "scan targets once and print open ports and findings", runScan})
}

func runScan(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("scan", stderr, "[target ...]")
	ports := fs.String("p", "top", "ports: list, ranges, 'top' or 'all', e.g. 22,80,8000-8100")
	allowRemote := fs.Bool("allow-remote", false, "permit targets outside loopback")
	format := fs.String("format", "table", "output format: "+strings.Join(report.Formats, ", "))
	state := fs.String("state", "", "history file; reports what changed since the last scan")
	failOn := fs.String("fail-on", "", "exit 1 when a finding reaches this severity")
	optFn := scanFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	opt, err := optFn()
	if err != nil {
		return err
	}
	specs := fs.Args()
	if len(specs) == 0 {
		specs = []string{"127.0.0.1"}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	hosts, err := target.Hosts(ctx, specs, *allowRemote, nil)
	if err != nil {
		return err
	}
	if *allowRemote {
		remoteWarning(stderr)
	}
	portList, err := target.Ports(*ports)
	if err != nil {
		return err
	}
	if err := target.CheckSize(hosts, portList); err != nil {
		return err
	}
	h := &history.History{}
	if *state != "" {
		if h, err = history.Load(*state); err != nil {
			return err
		}
	}
	st := store.New(h, *state)
	sc, err := st.Run(ctx, store.Plan{Hosts: hosts, Targets: specs, Ports: portList, PortSpec: *ports, Options: opt})
	if err != nil {
		return err
	}
	if err := report.Render(stdout, *format, sc); err != nil {
		return err
	}
	if *failOn != "" {
		gate, err := risk.ParseSeverity(*failOn)
		if err != nil {
			return err
		}
		for _, f := range sc.Findings {
			if f.Severity >= gate {
				fmt.Fprintf(stderr, "portscope: %s finding on %s:%d: %s\n", f.Severity, f.Host, f.Port, f.Title)
				return errFailed
			}
		}
	}
	return nil
}
