// Package fingerprint names the service behind an open port from what it
// says: the banner it sends first, or its reply to a small probe.
package fingerprint

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
)

// Match is what the bytes revealed.
type Match struct {
	Service string `json:"service"`
	Product string `json:"product,omitempty"`
	Version string `json:"version,omitempty"`
	// Auth records what an authentication-aware probe learned:
	// "none" when the service answered a command without credentials,
	// "required" when it refused.
	Auth string `json:"auth,omitempty"`
	Info string `json:"info,omitempty"`
}

// Known reports whether the service was identified.
func (m Match) Known() bool { return m.Service != "" && m.Service != "unknown" }

// Label is product and version, or the service name.
func (m Match) Label() string {
	switch {
	case m.Product != "" && m.Version != "":
		return m.Product + " " + m.Version
	case m.Product != "":
		return m.Product
	}
	return m.Service
}

// Probe is a payload sent to a port that stays silent.
type Probe struct {
	Name    string `json:"name"`
	Payload []byte `json:"-"`
}

// Probes are tried in order, each on a fresh connection, until one gets
// an answer. They are harmless requests: an HTTP HEAD, a Redis PING and a
// memcached version query.
var Probes = []Probe{
	{"http", []byte("HEAD / HTTP/1.0\r\nUser-Agent: portscope\r\n\r\n")},
	{"redis", []byte("PING\r\n")},
	{"memcached", []byte("version\r\n")},
}

type sig struct {
	service string
	re      *regexp.Regexp
	product int // submatch index, 0 for none
	version int
	fixed   string
}

var sigs = []sig{
	{"ssh", regexp.MustCompile(`^SSH-[\d.]+-(OpenSSH|dropbear|libssh|Cisco)[_-]?([\w.]+)?`), 1, 2, ""},
	{"ssh", regexp.MustCompile(`^SSH-[\d.]+-(\S+)`), 1, 0, ""},
	{"ftp", regexp.MustCompile(`(?i)^220[ -].*?(vsFTPd|ProFTPD|Pure-FTPd|FileZilla Server)[ /]*([\d.]+[a-z]?)?`), 1, 2, ""},
	{"ftp", regexp.MustCompile(`(?i)^220[ -].*\bFTP\b`), 0, 0, ""},
	{"smtp", regexp.MustCompile(`(?i)^220[ -]\S+ E?SMTP\s*(Postfix|Exim|Sendmail|Microsoft ESMTP MAIL Service)?[ /]?([\d.]+)?`), 1, 2, ""},
	{"pop3", regexp.MustCompile(`^\+OK\b(?:.*(Dovecot))?`), 1, 0, ""},
	{"imap", regexp.MustCompile(`^\* OK\b(?:.*(Dovecot|Cyrus|Courier))?`), 1, 0, ""},
	{"redis", regexp.MustCompile(`^\+PONG`), 0, 0, "Redis"},
	{"redis", regexp.MustCompile(`^-NOAUTH`), 0, 0, "Redis"},
	{"redis", regexp.MustCompile(`^-ERR .*(Redis|unknown command)`), 0, 0, "Redis"},
	{"memcached", regexp.MustCompile(`^VERSION ([\d.]+)`), 0, 1, "memcached"},
	{"vnc", regexp.MustCompile(`^RFB (\d{3}\.\d{3})`), 0, 1, "VNC"},
	{"telnet", regexp.MustCompile(`(?i)\b(login|username)\s*:\s*$`), 0, 0, ""},
}

var (
	reHTTP   = regexp.MustCompile(`^HTTP/\d(?:\.\d)? (\d{3})`)
	reServer = regexp.MustCompile(`(?im)^Server:\s*([^\r\n/ ]+)(?:/([\w.\-]+))?`)
)

// Identify reads a banner, or the reply to the named probe ("" for a
// banner the service sent unprompted).
func Identify(data []byte, probe string) Match {
	if len(data) == 0 {
		return Match{Service: "unknown"}
	}
	if m, ok := binary(data); ok {
		return m
	}
	text := string(data)
	if m := reHTTP.FindStringSubmatch(text); m != nil {
		out := Match{Service: "http", Info: "status " + m[1]}
		if s := reServer.FindStringSubmatch(text); s != nil {
			out.Product, out.Version = s[1], s[2]
		}
		return out
	}
	for _, s := range sigs {
		m := s.re.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		out := Match{Service: s.service, Product: s.fixed}
		if s.product > 0 && s.product < len(m) && m[s.product] != "" {
			out.Product = m[s.product]
		}
		if s.version > 0 && s.version < len(m) {
			out.Version = strings.TrimRight(m[s.version], ".")
		}
		if s.service == "redis" {
			switch {
			case strings.HasPrefix(text, "+PONG"):
				out.Auth = "none"
			case strings.HasPrefix(text, "-NOAUTH"):
				out.Auth = "required"
			}
		}
		if s.service == "memcached" {
			out.Auth = "none" // the binary-free text protocol has no auth
		}
		return out
	}
	if probe == "" && printable(data) > 0.85 {
		return Match{Service: "unknown", Info: "text banner"}
	}
	return Match{Service: "unknown"}
}

// binary recognises protocols whose greeting is not text.
func binary(data []byte) (Match, bool) {
	// Telnet opens with IAC option negotiation.
	if data[0] == 0xff && len(data) > 2 && data[1] >= 0xfb && data[1] <= 0xfe {
		return Match{Service: "telnet"}, true
	}
	// MySQL / MariaDB handshake v10: 3-byte length, sequence 0, protocol 10,
	// then a NUL-terminated server version.
	if len(data) > 6 && data[3] == 0 && data[4] == 0x0a {
		if end := bytes.IndexByte(data[5:], 0); end > 0 {
			v := string(data[5 : 5+end])
			product := "MySQL"
			if strings.Contains(strings.ToLower(v), "mariadb") {
				product = "MariaDB"
			}
			if i := strings.IndexByte(v, '-'); i > 0 {
				v = v[:i]
			}
			return Match{Service: "mysql", Product: product, Version: v}, true
		}
	}
	return Match{}, false
}

func printable(b []byte) float64 {
	n := 0
	for _, c := range b {
		if c == '\r' || c == '\n' || c == '\t' || (c >= 0x20 && c < 0x7f) {
			n++
		}
	}
	return float64(n) / float64(len(b))
}

// Clean returns a banner safe to show: printable ASCII, other bytes as
// \xNN, at most limit bytes of input.
func Clean(b []byte, limit int) string {
	if len(b) > limit {
		b = b[:limit]
	}
	var sb strings.Builder
	for _, c := range b {
		switch {
		case c == '\n':
			sb.WriteString(`\n`)
		case c == '\r':
			sb.WriteString(`\r`)
		case c >= 0x20 && c < 0x7f:
			sb.WriteByte(c)
		default:
			sb.WriteString(`\x`)
			sb.WriteString(strconv.FormatInt(int64(c)+0x100, 16)[1:])
		}
	}
	return sb.String()
}

// VersionLess compares dotted versions numerically ("7.4" < "8.0").
// Non-numeric suffixes are ignored.
func VersionLess(a, b string) bool {
	pa, pb := nums(a), nums(b)
	for i := 0; i < max(len(pa), len(pb)); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			return x < y
		}
	}
	return false
}

func nums(v string) []int {
	var out []int
	for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == 'p' || r == '-' || r == '_' }) {
		n, err := strconv.Atoi(strings.TrimRightFunc(part, func(r rune) bool { return r < '0' || r > '9' }))
		if err != nil {
			break
		}
		out = append(out, n)
	}
	return out
}
