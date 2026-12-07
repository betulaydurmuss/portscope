# Contributing

1. Use Go 1.25 and only the standard library.
2. Run `make test lint` before opening a pull request.
3. Every package under `internal/` keeps its tests next to it.
4. A new fingerprint needs a sample banner in `fingerprint_test.go` and, if
   it should show in the demo, a fake service in `internal/demo/lab.go`.
5. A new exposure check needs a row in `risk.Rules` with a fix, a case in
   `risk_test.go`, and must fire on the demo lab (`TestLabIsIdentified`).
6. Probes stay harmless: no exploits, no credential guessing, nothing that
   changes state on the target.
7. Tests scan only listeners they start on 127.0.0.1.
8. Commit messages follow Conventional Commits (`feat(fingerprint): ...`).
