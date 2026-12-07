package main

import (
	"context"
	"fmt"
	"io"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/betulaydurmuss/portscope/internal/demo"
	"github.com/betulaydurmuss/portscope/internal/risk"
)

func init() {
	register(command{"lab", "run fake services on loopback to practise against", lab})
	register(command{"rules", "list the exposure checks", rules})
}

func lab(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("lab", stderr, "[service ...]")
	if err := fs.Parse(args); err != nil {
		return err
	}
	l, err := demo.Start(fs.Args()...)
	if err != nil {
		return err
	}
	defer l.Close()
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PORT\tSERVICE\tWHAT IT PRETENDS TO BE")
	var ports []string
	for _, e := range l.List() {
		fmt.Fprintf(tw, "%d\t%s\t%s\n", e.Port, e.Name, e.Describe)
		ports = append(ports, fmt.Sprint(e.Port))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "\ntry: portscope scan -p %s 127.0.0.1\nctrl-c to stop\n", strings.Join(ports, ","))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return nil
}

func rules(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("rules", stderr, "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "RULE\tSEVERITY\tTECHNIQUE\tTITLE")
	for _, r := range risk.Rules {
		tech := "-"
		if r.Technique != "" {
			tech = r.Technique
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Name, r.Severity, tech, r.Title)
	}
	return tw.Flush()
}
