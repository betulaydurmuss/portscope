# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/betulaydurmuss/portscope/security/advisories/new)
rather than a public issue. Include the version, how to reproduce it and the
impact.

## Responsible use

portscope is for checking systems you own or have written permission to
test. Its defaults keep it there:

- Targets must be loopback addresses unless `-allow-remote` is passed, and
  names that resolve to any non-loopback address are refused the same way.
- A scan is capped at 1024 hosts and 1,048,576 probes, and new connections
  are rate-limited (400 a second by default).
- It uses full TCP connections and three harmless probes (an HTTP `HEAD`, a
  Redis `PING` and a memcached `version`). It sends no exploits and tries no
  credentials.
- The demo and the tests only scan fake services that portscope itself
  starts on 127.0.0.1.

## Design notes

- `serve` binds the panel to loopback and refuses other addresses unless
  `-listen-any` is given. When exposing it, set `-token` (or
  `PORTSCOPE_TOKEN`); the token is compared in constant time.
- `POST /api/scan` requires an `X-Portscope` header, so a page on another
  origin cannot trigger scans through a visitor's browser.
- Banners are attacker-controlled. They are reduced to printable ASCII with
  escapes before storage and escaped again before rendering, under a strict
  Content-Security-Policy.
