# Contributing to SHIKARI

Thanks for helping. SHIKARI is an Apache-2.0, terminal-first security
testing tool for authorised testing. Contributions that make hunts
deeper, reports more honest, or onboarding smoother are all welcome —
under a few non-negotiable rules that define the project.

## The honesty rules (read first)

These are not style preferences; PRs that break them will be asked to
change, however good the code is:

1. **No fake PASS.** A hunter/tool/flow that did not run says so, with
   the reason and the fix where one exists. A silent zero is a bug.
2. **Candidates ≠ confirmed ≠ payable.** Hunters emit candidates with
   evidence; `validate` re-confirms with benign controls. Nothing in
   code, docs or reports claims severity or bounty as fact.
3. **Distinct counts, dedup stated.** Headline numbers count distinct
   items; duplicates collapsed are said out loud. Never event totals
   dressed as findings.
4. **Scope and gates are sacred.** Out-of-scope requests are refused,
   destructive tests are always off, exploitation-class actions are
   per-run `--approve` gated (auto-approve off by default, per-run only,
   guards still stand). No PR may weaken a gate for convenience.
5. **Own accounts only.** Tests and fixtures use localhost/lab targets
   (the built-in `twin`) and seeded data — never real third-party
   accounts, emails or data.
6. **No secrets in the repo.** Keys, sessions, CA private keys, `.env`
   files and payload corpora never get committed. Secret values are
   never printed; masked views only.
7. **No telemetry.** Ever. No analytics, crash reporting or usage pings.
8. **Download-on-install, never bundle.** Third-party tools and payload
   lists are fetched from upstream on user consent, pinned and
   hash-verified, under their own licenses. Do not vendor copyleft
   tools or payload trees into this repo.

## Getting set up

Requires Go (see `go.mod` for the version):

```bash
git clone https://github.com/kuh4ff/shikari.git
cd shikari
go build -trimpath -ldflags "-s -w" -o shikari .
./shikari version
./shikari doctor
```

Practise against the seeded localhost target, never a real site:

```bash
./shikari twin setup
./shikari twin serve    # 127.0.0.1 only
```

## Running tests

```bash
go vet ./...
go test ./...
```

- A PR should keep the full suite green in one invocation. If you could
  not run the full suite, say exactly which targeted tests you ran —
  "targeted PASS" is honest, an implied full-suite claim is not.
- New behaviour needs a test. Gate/scope/approval paths need regression
  tests proving the gate still gates (including via alternate entry
  points — TUI, multiflow/bridge flows, auto mode).
- Tests must not touch the network, the real user cache/config, or real
  targets. Use loopback servers and temp dirs, like the existing suite.
- Environment-dependent tests (needing a real external binary) must say
  so and skip by name when the binary is absent, not fail mysteriously
  or pass vacuously.

## What to work on

- **Hunters/flows:** new bug-class coverage with candidate evidence +
  benign-control validation, per-endpoint tailored — not one generic
  script sprayed everywhere.
- **Catalog tools:** install recipes with pinned version + SHA-256 where
  upstream allows, a smoke test, and honest named errors per platform
  (linux-only tools say so on Windows/macOS). Check the current honest
  install accounting in [docs/tools.md](docs/tools.md) before claiming
  a count changes — and update it with fresh proof, not arithmetic.
- **Report quality:** journal accounting, coverage honesty, dedup,
  per-tool argv/exit/duration. The report is the product.
- **Docs:** onboarding, troubleshooting, FAQ. Claims must be true today;
  publish-pending or proof-pending things are labelled as such.
- **Platform proof:** Windows/macOS real-machine verification of
  install/update/tool paths is genuinely valuable — report exactly what
  you ran, on what, with output.

## Pull requests

- One logical change per PR; describe what changed, why, and how you
  verified it (commands + results). "Works on my machine" without the
  command output is not verification.
- Keep diffs reviewable: no drive-by reformatting of unrelated files,
  no version bumps unless the change is a release change.
- Update docs in the same PR when behaviour or counts change. If a
  number in the README/docs becomes true or stops being true because of
  your PR, the PR fixes the number.
- Commit messages: imperative, specific (`tools: pin X v1.2.3 with
  sha256`, not `fixes`).

## Reporting bugs and security issues

- Ordinary bugs: GitHub issues, with `shikari version`, OS/arch, exact
  command, expected vs actual, and relevant doctor/journal lines.
  Redact secrets — never paste keys, cookies or tokens.
- Security issues in SHIKARI itself (scope/gate bypass, credential
  leakage, unsafe downloads): privately, per [SECURITY.md](SECURITY.md).
  Never a public issue with exploit details.
- Findings about targets you tested belong to those targets' programs,
  not here — and never include another person's data.

## Code of conduct, briefly

Be direct, be honest about what you proved, and assume the other person
is too. Disagree about evidence all day; that is the project working as
intended.
