package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/betulaydurmuss/portscope/internal/demo"
	"github.com/betulaydurmuss/portscope/internal/history"
	"github.com/betulaydurmuss/portscope/internal/logging"
	"github.com/betulaydurmuss/portscope/internal/server"
	"github.com/betulaydurmuss/portscope/internal/store"
	"github.com/betulaydurmuss/portscope/internal/target"
)

func init() {
	register(command{"serve", "rescan on an interval and host the panel on loopback", serve})
}

func serve(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("serve", stderr, "[target ...]")
	addr := fs.String("addr", "127.0.0.1:8743", "panel listen address")
	listenAny := fs.Bool("listen-any", false, "permit a panel address other than loopback")
	token := fs.String("token", os.Getenv("PORTSCOPE_TOKEN"), "API token (default $PORTSCOPE_TOKEN)")
	ports := fs.String("p", "top", "ports: list, ranges, 'top' or 'all'")
	allowRemote := fs.Bool("allow-remote", false, "permit scan targets outside loopback")
	every := fs.Duration("every", 10*time.Minute, "time between scans")
	state := fs.String("state", "", "history file to load and update")
	demoMode := fs.Bool("demo", false, "start a lab of fake services on loopback and scan only those")
	logFormat := fs.String("log-format", "text", "log format: text or json")
	logLevel := fs.String("log-level", "info", "log level")
	optFn := scanFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	opt, err := optFn()
	if err != nil {
		return err
	}
	if err := guardAddr(*addr, *listenAny); err != nil {
		return err
	}
	log, err := logging.New(stderr, *logFormat, *logLevel)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	specs := fs.Args()
	if len(specs) == 0 {
		specs = []string{"127.0.0.1"}
	}
	meta := server.Meta{Version: version, Started: time.Now().UTC(), Mode: "watch", Targets: specs, Ports: *ports,
		Interval: *every, AllowRemote: *allowRemote, Rate: opt.Rate}

	var plan func() store.Plan
	if *demoMode {
		lab, err := demo.Start()
		if err != nil {
			return err
		}
		defer lab.Close()
		if *every == 10*time.Minute {
			*every = 20 * time.Second
		}
		meta.Mode, meta.Interval, meta.Targets, meta.Ports = "demo", *every, []string{"127.0.0.1"}, "demo lab"
		meta.Lab = lab.List()
		hosts, _ := target.Hosts(ctx, []string{"127.0.0.1"}, false, nil)
		plan = func() store.Plan {
			ps := lab.Ports()
			return store.Plan{Hosts: hosts, Targets: meta.Targets, Ports: ps, PortSpec: portsLabel(ps), Options: opt}
		}
		go lab.Churn(ctx, *every+*every/2, func(name string, up bool) { log.Info("lab change", "service", name, "up", up) })
	} else {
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
		plan = func() store.Plan {
			return store.Plan{Hosts: hosts, Targets: specs, Ports: portList, PortSpec: *ports, Options: opt}
		}
	}

	h := &history.History{}
	if *state != "" {
		if h, err = history.Load(*state); err != nil {
			return err
		}
	}
	st := store.New(h, *state)
	go st.Loop(ctx, plan, *every, func(err error) { log.Error("scan failed", "err", err) })

	srv := &http.Server{
		Addr: *addr,
		Handler: server.New(server.Options{
			Store: st, Log: log, Token: *token, Meta: meta,
			ScanNow: func(ctx context.Context) error { _, err := st.Run(ctx, plan()); return err },
		}),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	link := panelURL(ln.Addr().String(), *token)
	log.Info("serving", "url", link, "mode", meta.Mode, "targets", strings.Join(meta.Targets, " "), "every", *every)
	fmt.Fprintf(stdout, "panel: %s\n", link)

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}

func portsLabel(ps []int) string {
	parts := make([]string, len(ps))
	for i, p := range ps {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ",")
}

// guardAddr refuses a panel address outside loopback unless the operator
// opted in. An empty host means every interface.
func guardAddr(addr string, any bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", addr, err)
	}
	if any || strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing to listen on %q: the panel maps your services; use a loopback address or pass -listen-any with -token", addr)
}

func panelURL(addr, token string) string {
	u := url.URL{Scheme: "http", Host: addr, Path: "/"}
	if token != "" {
		u.RawQuery = url.Values{"token": {token}}.Encode()
	}
	return u.String()
}
