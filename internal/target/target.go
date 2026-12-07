// Package target expands host and port specifications and enforces the
// scope rule: only loopback addresses unless the operator explicitly
// allows remote targets.
package target

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// Limits keep a typo from turning into a sweep of a whole network.
const (
	MaxHosts = 1024
	MaxProbe = 1 << 20 // hosts x ports
)

// ErrRemote is returned for a non-loopback target without permission.
var ErrRemote = errors.New("target is not a loopback address; pass -allow-remote, and only for systems you are authorized to test")

// Host is one address to scan, with the name it was given as.
type Host struct {
	Addr netip.Addr `json:"addr"`
	Name string     `json:"name,omitempty"`
}

// String is the address, plus the name when one was given.
func (h Host) String() string {
	if h.Name != "" && h.Name != h.Addr.String() {
		return h.Name + " (" + h.Addr.String() + ")"
	}
	return h.Addr.String()
}

// Resolver looks names up; net.DefaultResolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Hosts expands specs: addresses, CIDR blocks, last-octet ranges
// ("192.0.2.10-20") and names. Every resulting address must be loopback
// unless allowRemote is set.
func Hosts(ctx context.Context, specs []string, allowRemote bool, r Resolver) ([]Host, error) {
	if r == nil {
		r = net.DefaultResolver
	}
	seen := map[netip.Addr]bool{}
	var out []Host
	add := func(a netip.Addr, name string) error {
		a = a.Unmap()
		if !allowRemote && !a.IsLoopback() {
			return fmt.Errorf("%s: %w", a, ErrRemote)
		}
		if seen[a] {
			return nil
		}
		seen[a] = true
		out = append(out, Host{Addr: a, Name: name})
		if len(out) > MaxHosts {
			return fmt.Errorf("more than %d hosts; narrow the target", MaxHosts)
		}
		return nil
	}
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		switch {
		case spec == "":
			continue
		case strings.Contains(spec, "/"):
			p, err := netip.ParsePrefix(spec)
			if err != nil {
				return nil, fmt.Errorf("%q: %w", spec, err)
			}
			if bits := p.Addr().BitLen() - p.Bits(); bits > 10 {
				return nil, fmt.Errorf("%q spans more than %d addresses", spec, MaxHosts)
			}
			for a := p.Masked().Addr(); p.Contains(a); a = a.Next() {
				if err := add(a, ""); err != nil {
					return nil, err
				}
			}
		case isRange(spec):
			from, to, err := lastOctetRange(spec)
			if err != nil {
				return nil, err
			}
			for a := from; a.Compare(to) <= 0; a = a.Next() {
				if err := add(a, ""); err != nil {
					return nil, err
				}
			}
		default:
			if a, err := netip.ParseAddr(spec); err == nil {
				if err := add(a, ""); err != nil {
					return nil, err
				}
				continue
			}
			addrs, err := r.LookupNetIP(ctx, "ip", spec)
			if err != nil {
				return nil, fmt.Errorf("resolve %q: %w", spec, err)
			}
			for _, a := range addrs {
				if err := add(a, spec); err != nil {
					return nil, err
				}
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no targets")
	}
	return out, nil
}

func isRange(s string) bool {
	i := strings.LastIndexByte(s, '-')
	return i > 0 && strings.Count(s, ".") == 3 && !strings.Contains(s[i:], ".")
}

func lastOctetRange(s string) (netip.Addr, netip.Addr, error) {
	i := strings.LastIndexByte(s, '-')
	from, err := netip.ParseAddr(s[:i])
	if err != nil || !from.Is4() {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("%q: bad range start", s)
	}
	end, err := strconv.Atoi(s[i+1:])
	b := from.As4()
	if err != nil || end < int(b[3]) || end > 255 {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("%q: bad range end", s)
	}
	b[3] = byte(end) //nolint:gosec // b is a [4]byte from As4
	return from, netip.AddrFrom4(b), nil
}

// Top lists the ports scanned by "top": the services most often found
// listening, in no particular order.
var Top = []int{
	20, 21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465, 514,
	515, 587, 631, 636, 873, 993, 995, 1025, 1080, 1194, 1433, 1521, 1723, 1883, 2049, 2181, 2375, 2376, 3000, 3128,
	3306, 3389, 4369, 5000, 5060, 5432, 5601, 5672, 5900, 5984, 6379, 6443, 7001, 8000, 8008, 8080, 8081, 8443, 8888, 9000,
	9042, 9090, 9092, 9200, 9300, 9418, 10000, 11211, 15672, 27017,
}

// Ports parses "22,80,8000-8100", "top" or "all", sorted and deduplicated.
func Ports(spec string) ([]int, error) {
	set := map[int]bool{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		switch {
		case part == "":
			continue
		case part == "top":
			for _, p := range Top {
				set[p] = true
			}
		case part == "all":
			for p := 1; p <= 65535; p++ {
				set[p] = true
			}
		case strings.Contains(part, "-"):
			a, b, _ := strings.Cut(part, "-")
			lo, err1 := strconv.Atoi(a)
			hi, err2 := strconv.Atoi(b)
			if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
				return nil, fmt.Errorf("bad port range %q", part)
			}
			for p := lo; p <= hi; p++ {
				set[p] = true
			}
		default:
			p, err := strconv.Atoi(part)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("bad port %q", part)
			}
			set[p] = true
		}
	}
	if len(set) == 0 {
		return nil, errors.New("no ports")
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

// CheckSize refuses scans larger than MaxProbe connections.
func CheckSize(hosts []Host, ports []int) error {
	if n := len(hosts) * len(ports); n > MaxProbe {
		return fmt.Errorf("%d hosts x %d ports is %d probes, over the %d limit", len(hosts), len(ports), n, MaxProbe)
	}
	return nil
}
