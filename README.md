<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
    <img src="docs/assets/wordmark-light.svg" alt="portscope" width="380">
  </picture>
</p>

<p align="center">TCP port scanning that names the services it finds, grades the exposure and tracks what changes between scans, with a live sonar panel.</p>

<p align="center">
  <a href="https://github.com/betulaydurmuss/portscope/actions/workflows/ci.yml"><img src="https://github.com/betulaydurmuss/portscope/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://github.com/betulaydurmuss/portscope/actions/workflows/codeql.yml"><img src="https://github.com/betulaydurmuss/portscope/actions/workflows/codeql.yml/badge.svg" alt="codeql"></a>
  <img src="https://img.shields.io/badge/go-1.25-00ADD8" alt="Go 1.25">
  <img src="https://img.shields.io/badge/dependencies-none-22d3ee" alt="no dependencies">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT"></a>
</p>

![Overview](docs/screenshots/overview.png)

## What it does

portscope makes a full TCP connection to each port, so it needs no privileges.
For every port that accepts, it reads the banner the service sends first, or,
if the service stays silent, sends one of three harmless probes: an HTTP
`HEAD`, a Redis `PING` or a memcached `version`. From the reply it names the
service and its version: SSH, FTP, SMTP, POP3, IMAP, HTTP, Redis, memcached,
VNC, telnet and MySQL/MariaDB.

Then it grades what it found. An open Redis that answers `PING` without a
password is critical; telnet, VNC, memcached and reachable databases are high;
outdated OpenSSH and FTP are medium; version disclosure is low. Every finding
carries an ATT&CK technique and a concrete fix. With a state file, each scan
is compared with the last one, so a service that appears, disappears or
changes its banner is reported as a change.

It is a single static binary built only on the Go standard library.

## Scope and safety

- **Loopback only by default.** Any target outside 127.0.0.0/8 or ::1,
  including names that resolve elsewhere, is refused unless you pass
  `-allow-remote`. Only scan systems you own or have written permission to test.
- **Polite by default:** 400 new connections a second, 64 in flight, at most
  1024 hosts and about a million probes per scan.
- **No exploits, no credential guessing.** The probes are ordinary requests.
- **The demo scans only itself.** `serve -demo` and `lab` start fake services
  on random 127.0.0.1 ports and scan only those, never anything else running
  on your machine. Tests do the same.

## Architecture

```mermaid
flowchart LR
  T[target: loopback guard] --> S[scan: connect, banner, probes]
  S --> F[fingerprint]
  S --> ST[store]
  ST --> R[risk checks]
  ST --> H[history and diffs]
  ST --> CLI[scan: table / json / markdown]
  ST --> SRV[server: API + SSE]
  SRV --> UI[embedded panel]
```

More in [docs/architecture.md](docs/architecture.md).

## Screenshots

The sonar shows every open port as a blip on a spoke, one ring per host. While
a scan runs the sweep follows its progress and new ports flash in as they
answer; between scans it idles round and the blips fade like a phosphor
screen.

![Sonar](docs/screenshots/sonar.png)

| Port detail | Open ports |
|---|---|
| ![Port](docs/screenshots/port.png) | ![Ports](docs/screenshots/ports.png) |
| **Findings** | **Changes** |
| ![Findings](docs/screenshots/findings.png) | ![Changes](docs/screenshots/changes.png) |
| **Scan history** | **ATT&CK** |
| ![Scans](docs/screenshots/scans.png) | ![ATT&CK](docs/screenshots/attack.png) |

## Install

```bash
go install github.com/betulaydurmuss/portscope/cmd/portscope@latest
```

Or download a binary from [Releases](https://github.com/betulaydurmuss/portscope/releases),
or run the demo container:

```bash
docker compose -f deploy/docker-compose.yml up --build   # http://127.0.0.1:8743/?token=change-me
```

## Usage

```bash
portscope scan                                   # top ports on 127.0.0.1
portscope scan -p 1-65535 localhost              # every port
portscope scan -p 22,80,6379 -format json ::1
portscope scan -state scans.json -fail-on high   # report changes, exit 1 on high findings

portscope serve -p top -every 5m -state scans.json   # panel on 127.0.0.1:8743
portscope serve -demo                                # fake services, rescanned every 20s

portscope lab                                    # run the fake services yourself
portscope rules                                  # list the checks

# Remote targets need an explicit opt-in, and permission from their owner:
portscope scan -allow-remote -p top 192.0.2.10
```

Tuning: `-timeout`, `-wait` (banner wait), `-concurrency`, `-rate`, `-no-grab`.

```text
$ portscope lab &
$ portscope scan -p 63025-63037 127.0.0.1
portscope: 127.0.0.1, ports 63025-63037, 13 probes in 3.64s
open 13  closed 0  filtered 0  risk 100/100

HOST       PORT   SERVICE    SOFTWARE          RTT    BANNER
127.0.0.1  63025  ssh        OpenSSH 7.4       1.1ms  SSH-2.0-OpenSSH_7.4\r\n
127.0.0.1  63029  redis      Redis             0.0ms  +PONG\r\n
127.0.0.1  63033  telnet     telnet            0.0ms  \xff\xfd\x18\xff\xfd \xff\xfd#\r\ndemo-host log…
127.0.0.1  63034  mysql      MySQL 5.7.33      0.0ms  \x10\x00\x00\x00\n5.7.33-log\x00\x08\x00\x00\x00
...

SEVERITY  PORT             FINDING                               TECHNIQUE
CRITICAL  127.0.0.1:63029  Redis answers without authentication  T1210
HIGH      127.0.0.1:63033  Telnet login exposed                  T1133
HIGH      127.0.0.1:63034  Database port reachable               T1190
MEDIUM    127.0.0.1:63025  Outdated OpenSSH                      T1021.004
...
```

A full JSON result of that scan is in [testdata/scan.json](testdata/scan.json).

## Panel security

`serve` binds the panel to loopback and refuses other addresses unless
`-listen-any` is passed; set `-token` (or `PORTSCOPE_TOKEN`) when you do. The
"Scan now" endpoint requires a custom header so other sites cannot trigger
scans through your browser. See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE), Copyright (c) 2026 Betülay Durmuş
