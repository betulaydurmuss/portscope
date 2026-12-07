# Architecture

```mermaid
flowchart LR
  T[target: hosts, ports, loopback guard] --> S[scan: connect, banner, probes]
  S --> F[fingerprint]
  F --> S
  S --> ST[store: live progress, history]
  ST --> R[risk: exposure checks]
  R --> ST
  ST --> H[history: diff, state file]
  ST --> REP[report: summary, renderers]
  REP --> CLI[scan: table / json / markdown]
  ST --> SRV[server: API + SSE]
  SRV --> UI[embedded panel]
  LAB[demo lab: fake services on 127.0.0.1] -.-> S
```

## Packages

| Package | Role |
|---|---|
| `internal/target` | Expands addresses, CIDR blocks, last-octet ranges and names; refuses anything outside loopback without `-allow-remote`; parses port lists, ranges, `top` and `all`; caps scan size. |
| `internal/scan` | Worker pool with a connection rate limit. Each probe is a full TCP connect: accepted means open, refused means closed, a timeout means filtered. Open ports get a banner read and, if silent, three probes on fresh connections. |
| `internal/fingerprint` | Signatures for SSH, FTP, SMTP, POP3, IMAP, HTTP (`Server` header), Redis (and whether it wants a password), memcached, VNC, telnet (IAC negotiation) and the MySQL/MariaDB handshake. Banners are cleaned to printable ASCII. |
| `internal/risk` | Exposure checks on what was identified, each with a severity, an ATT&CK technique and a fix. |
| `internal/history` | Finished scans, diffs between them and the JSON state file. |
| `internal/store` | Runs one scan at a time, streams events, records and saves history. |
| `internal/report` | Panel summary and the `scan` renderers. |
| `internal/server` | JSON API, event stream, token guard, security headers and the embedded UI. |
| `internal/demo` | Thirteen fake services on random loopback ports, some switched off and on between scans. |

## States

| State | Meaning |
|---|---|
| open | the handshake completed |
| closed | the host answered with a reset |
| filtered | no answer before `-timeout` (a firewall dropping packets, or a host that is down) |

Windows answers a connection to a closed loopback port only after about two
seconds; with a short `-timeout` such ports show as filtered there.

## Diffs

A port counts as closed in a diff only if the newer scan probed it, so
narrowing the port list does not produce a flood of false closures. An
interrupted scan records no changes at all.
