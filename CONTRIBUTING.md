# Contributing to SHIKARI

SHIKARI is a dual-use security testing tool for systems you own or are
explicitly authorised to test (bug bounty scope, own apps, labs). See
[DISCLOSURE](DISCLOSURE) and [SECURITY.md](SECURITY.md). Contributions
must keep that boundary: scope-first, approval-gated exploitation, no
telemetry, no testing other people's accounts or data.

## Build and test

You need Go (see `go.mod` for the version). Windows and Linux only —
there is no macOS build.

```bash
go build -o shikari .
go vet ./...
go test ./...
```

A red suite does not ship. If a test cannot run on your platform, it
must skip with a named reason — never a silent zero.

## Honesty rules

These are the project's core rules; PRs that break them will not merge:

- **No fake PASS.** Installing is not hunting, seeded/lab results are
  not real-target results, and a version/help output is not proof a
  feature works. Say what was actually measured, with the date.
- **Named skips.** Anything that did not run says why (missing key,
  lease-uncovered, approve-required, manual by design, platform).
- **Distinct counts.** Count distinct tools/flows/findings and state
  the denominator; never headline an event total.
- **Confirmed means confirmed.** Candidates stay candidates until
  re-confirmed with benign controls. Severity and bounty are never
  claimed by the tool.
- **Approval gates are sacred.** Exploitation-class actions need
  per-run `--approve`; no change may widen a gate silently.
- **Third-party tools stay upstream.** Catalog tools and payload lists
  are downloaded on user consent under their own licenses, never
  bundled or redistributed inside SHIKARI.

## Good PRs

- One change, with the test that proves it (probe first: show the
  failing case, then the fix).
- Counts in docs/README updated only with a recount from the
  registry/catalog, not copied from an older number.
- No secrets, tokens, session cookies or personal data in code, tests,
  fixtures or commit messages — masked views only.
- Security issues in SHIKARI itself go through the private channel in
  [SECURITY.md](SECURITY.md), not a public issue.

## License

By contributing you agree your contribution is licensed under
Apache-2.0 (see [LICENSE](LICENSE)).
