// Package scan runs TCP connect scans: a full handshake per port, so it
// needs no privileges and leaves an ordinary connection in the target's
// logs. Open ports get a banner grab and, if they stay silent, a few
// harmless probes.
package scan

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/betulaydurmuss/portscope/internal/fingerprint"
	"github.com/betulaydurmuss/portscope/internal/target"
)

// State of a port.
type State string

// Port states.
const (
	Open     State = "open"
	Closed   State = "closed"
	Filtered State = "filtered"
)

// Result is one probed port.
type Result struct {
	Host   string            `json:"host"`
	Name   string            `json:"name,omitempty"`
	Port   int               `json:"port"`
	State  State             `json:"state"`
	RTT    float64           `json:"rtt_ms"`
	Banner string            `json:"banner,omitempty"`
	Probe  string            `json:"probe,omitempty"`
	Match  fingerprint.Match `json:"match"`
	At     time.Time         `json:"at"`
}

// Addr is host:port.
func (r Result) Addr() string { return net.JoinHostPort(r.Host, strconv.Itoa(r.Port)) }

// Options tune a scan.
type Options struct {
	// Timeout bounds each connection attempt.
	Timeout time.Duration
	// BannerWait is how long to wait for a service to speak first, and
	// for each probe's reply.
	BannerWait time.Duration
	// Concurrency is the number of connections in flight.
	Concurrency int
	// Rate caps new connections per second; 0 means no cap.
	Rate int
	// Grab enables banner grabbing and probes on open ports.
	Grab bool
	// Dial replaces the dialer, for tests.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Defaults are polite: a few hundred connections a second.
func Defaults() Options {
	return Options{Timeout: 1500 * time.Millisecond, BannerWait: 900 * time.Millisecond, Concurrency: 64, Rate: 400, Grab: true}
}

type job struct {
	host target.Host
	port int
}

// Run probes every port of every host and calls emit for each result, in
// no particular order, from several goroutines at once; emit must be safe
// for concurrent use. Run returns when all probes finish or ctx ends.
func Run(ctx context.Context, hosts []target.Host, ports []int, opt Options, emit func(Result)) error {
	if opt.Concurrency <= 0 {
		opt.Concurrency = 1
	}
	if opt.Dial == nil {
		d := &net.Dialer{Timeout: opt.Timeout}
		opt.Dial = d.DialContext
	}
	jobs := make(chan job)
	var tick <-chan time.Time
	if opt.Rate > 0 {
		t := time.NewTicker(time.Second / time.Duration(opt.Rate))
		defer t.Stop()
		tick = t.C
	}
	var wg sync.WaitGroup
	for range min(opt.Concurrency, len(hosts)*len(ports)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				emit(probe(ctx, j, opt))
			}
		}()
	}
	var err error
feed:
	for _, p := range ports {
		for _, h := range hosts {
			if tick != nil {
				select {
				case <-ctx.Done():
					err = ctx.Err()
					break feed
				case <-tick:
				}
			}
			select {
			case <-ctx.Done():
				err = ctx.Err()
				break feed
			case jobs <- job{h, p}:
			}
		}
	}
	close(jobs)
	wg.Wait()
	return err
}

func probe(ctx context.Context, j job, opt Options) Result {
	addr := netip.AddrPortFrom(j.host.Addr, uint16(j.port)).String() // #nosec G115 -- ports are validated to 1-65535
	r := Result{Host: j.host.Addr.String(), Name: j.host.Name, Port: j.port, At: time.Now().UTC()}
	dctx, cancel := context.WithTimeout(ctx, opt.Timeout)
	start := time.Now()
	c, err := opt.Dial(dctx, "tcp", addr)
	cancel()
	r.RTT = float64(time.Since(start).Microseconds()) / 1000
	if err != nil {
		r.State = classify(err)
		return r
	}
	r.State = Open
	if !opt.Grab {
		_ = c.Close()
		r.Match = fingerprint.Match{Service: "unknown"}
		return r
	}
	data := read(c, opt.BannerWait)
	_ = c.Close()
	if len(data) > 0 {
		r.Banner = fingerprint.Clean(data, 256)
		r.Match = fingerprint.Identify(data, "")
		return r
	}
	for _, p := range fingerprint.Probes {
		pctx, cancel := context.WithTimeout(ctx, opt.Timeout)
		c, err := opt.Dial(pctx, "tcp", addr)
		cancel()
		if err != nil {
			break
		}
		_ = c.SetWriteDeadline(time.Now().Add(opt.BannerWait))
		if _, err := c.Write(p.Payload); err != nil {
			_ = c.Close()
			continue
		}
		data := read(c, opt.BannerWait)
		_ = c.Close()
		if len(data) > 0 {
			m := fingerprint.Identify(data, p.Name)
			// Redis rejects the HTTP probe with an error that names it but
			// says nothing about auth; let the PING probe settle that.
			settled := m.Known() && (m.Service != "redis" || m.Auth != "")
			if settled || p.Name == fingerprint.Probes[len(fingerprint.Probes)-1].Name {
				r.Banner, r.Probe, r.Match = fingerprint.Clean(data, 256), p.Name, m
				return r
			}
		}
	}
	r.Match = fingerprint.Match{Service: "unknown", Info: "silent"}
	return r
}

// read collects what the peer sends until it pauses or wait elapses.
func read(c net.Conn, wait time.Duration) []byte {
	buf := make([]byte, 0, 512)
	tmp := make([]byte, 512)
	deadline := time.Now().Add(wait)
	for len(buf) < 1024 {
		_ = c.SetReadDeadline(deadline)
		n, err := c.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
		// Once something arrived, give the rest a short moment only.
		if d := time.Now().Add(150 * time.Millisecond); d.Before(deadline) {
			deadline = d
		}
	}
	return buf
}

func classify(err error) State {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return Filtered
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return Filtered
	}
	return Closed
}
