// Command portscope scans TCP ports, names the services behind them and
// grades the exposure. It scans loopback only unless told otherwise.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"github.com/betulaydurmuss/portscope/internal/scan"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

type command struct {
	name    string
	summary string
	run     func(args []string, stdout, stderr io.Writer) error
}

var commands = map[string]command{}

func register(c command) { commands[c.name] = c }

var (
	errUsage  = errors.New("usage")
	errFailed = errors.New("failed")
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage(stderr)
		return 2
	}
	c, ok := commands[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "portscope: unknown command %q\n\n", args[0])
		usage(stderr)
		return 2
	}
	if err := c.run(args[1:], stdout, stderr); err != nil {
		switch {
		case errors.Is(err, errUsage), errors.Is(err, flag.ErrHelp):
			return 2
		case errors.Is(err, errFailed):
			return 1
		}
		fmt.Fprintf(stderr, "portscope %s: %v\n", c.name, err)
		return 1
	}
	return 0
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "portscope - TCP port scanning with service fingerprints and exposure grading")
	fmt.Fprintln(w, "\nusage: portscope <command> [flags] [targets]")
	fmt.Fprintln(w, "\ncommands:")
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(w, "  %-8s %s\n", n, commands[n].summary)
	}
	fmt.Fprintln(w, "\nTargets are loopback-only unless -allow-remote is given.")
	fmt.Fprintln(w, "Only scan systems you own or are authorized to test.")
}

func newFlags(name string, stderr io.Writer, args string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: portscope %s [flags] %s\n\nflags:\n", name, args)
		fs.PrintDefaults()
	}
	return fs
}

// scanFlags registers the options shared by scan and serve.
func scanFlags(fs *flag.FlagSet) func() (scan.Options, error) {
	o := scan.Defaults()
	fs.DurationVar(&o.Timeout, "timeout", o.Timeout, "connect timeout per port")
	fs.DurationVar(&o.BannerWait, "wait", o.BannerWait, "how long to wait for a banner or probe reply")
	fs.IntVar(&o.Concurrency, "concurrency", o.Concurrency, "connections in flight")
	fs.IntVar(&o.Rate, "rate", o.Rate, "new connections per second (0 for no cap)")
	noGrab := fs.Bool("no-grab", false, "only check open/closed, send nothing")
	return func() (scan.Options, error) {
		o.Grab = !*noGrab
		switch {
		case o.Concurrency < 1 || o.Concurrency > 1024:
			return o, errors.New("-concurrency must be 1 to 1024")
		case o.Rate < 0 || o.Rate > 5000:
			return o, errors.New("-rate must be 0 to 5000")
		case o.Timeout < 50*time.Millisecond || o.Timeout > 30*time.Second:
			return o, errors.New("-timeout must be between 50ms and 30s")
		}
		return o, nil
	}
}

func remoteWarning(w io.Writer) {
	fmt.Fprintln(w, "portscope: -allow-remote is set; scan only systems you own or have written permission to test")
}

func init() {
	register(command{"version", "print the version", func(_ []string, stdout, _ io.Writer) error {
		_, err := fmt.Fprintln(stdout, "portscope", version)
		return err
	}})
}
