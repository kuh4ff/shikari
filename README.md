<div align="center">

<img src="assets/banner.svg" alt="SHIKARI — authorised web security testing tool for bug bounty hunters, penetration testers and AppSec engineers" width="100%"/>

# SHIKARI — Bug Bounty &amp; Web Security Testing Tool

**One terminal. 122 built-in hunters. A 152-tool catalog. Evidence-first reports a triager can replay.**

[![Release](https://img.shields.io/github/v/release/kuh4ff/shikari?style=for-the-badge&logo=github&label=GitHub%20Release&color=22c55e)](https://github.com/kuh4ff/shikari/releases/latest)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue?style=for-the-badge)](LICENSE)
[![Platforms](https://img.shields.io/badge/Linux%20%7C%20Windows-supported-22c55e?style=for-the-badge)](#install)
[![Hunters](https://img.shields.io/badge/built--in%20hunters-122-818cf8?style=for-the-badge)](#what-it-hunts)
[![Tool catalog](https://img.shields.io/badge/tool%20catalog-152-e879f9?style=for-the-badge)](#the-152-tool-catalog)
[![Telemetry](https://img.shields.io/badge/telemetry-none-0ea5e9?style=for-the-badge)](#safety-and-approval-model)

```bash
curl -fsSL https://github.com/kuh4ff/shikari/releases/latest/download/install.sh | sh
shikari
```

Windows (PowerShell): `irm https://github.com/kuh4ff/shikari/releases/latest/download/install.ps1 | iex`

*For systems you own or are explicitly authorised to test — bug bounty scope, your own apps, labs.*

</div>

---

## Why bug bounty hunters use SHIKARI

Most scanners give you noise. SHIKARI is built around the hunter's real
workflow: **recon → hunt → validate → report**, with evidence recorded at every step.

- 🎯 **122 built-in hunters** inside one binary — no downloads needed for the built-in hunters (testing a live target still needs network to that target):
  61 core hunters (H01–H61), 46 bug-class hunters (BC01–BC46) and
  15 PortSwigger-style hunters (PSW01–PSW15) covering IDOR/BOLA, XSS, SSRF,
  SQL injection, SSTI, auth bypass, JWT flaws, GraphQL, race conditions,
  open redirect, CORS, cache poisoning, request smuggling checks and more.
- 🧰 **152-tool catalog** — the external tools hunters already trust
  (subdomain enumeration, crawling, fuzzing, nuclei-style templates and
  more), installed on your consent from their upstream projects,
  SHA-256 verified where a pin exists (prebuilt routes), each under its own license.
- 🧾 **Report is the product.** Every run produces a bundle: Markdown, HTML
  and SARIF reports, per-tool output with argv and exit codes, a journal of
  everything that ran, was skipped or was blocked — with reasons. Candidates
  are separated from confirmed findings; nothing is inflated.
- ✅ **Validate before you claim.** Candidates are re-confirmed with benign
  controls before they are called findings. Seeded/lab targets confirm; on
  real targets no finding has been confirmed or paid yet (28 Dec 2026) —
  treat candidates as leads and reproduce manually before filing.
- 🖥️ **TUI-first, CLI-complete.** Bare `shikari` opens the interactive
  terminal UI; the main stages are also scriptable from the command line.
- 🔒 **Safe by construction.** Scope file first, out-of-scope requests
  refused, destructive tests always off, exploitation-class actions
  approval-gated per run, rate limits honoured. **No telemetry. None.**
- 🤖 **AI optional and currently off.** The deterministic engine runs fully
  without AI. The optional AI advisor (Luna) is off in current builds; when
  enabled it can only advise, never override scope or approvals.

## A CLI bug hunting tool for every stage of the hunt

Whether you searched for a **bug hunting tool**, a **CLI vulnerability
scanner**, a **web penetration testing tool**, a **recon automation tool**
or an **OWASP testing toolkit**, SHIKARI covers the same ground hunters
actually work: subdomain enumeration and attack-surface discovery, endpoint
and parameter discovery, JavaScript bundle mining, payload-based probing
with explicit approval, IDOR and broken-access-control testing, XSS and
SSRF checks, SQL injection and SSTI detection, GraphQL and REST API
security testing, JWT and authentication testing, race-condition testing,
and triager-ready evidence reports.

It is built for **bug bounty hunters**, **penetration testers**,
**AppSec engineers** and **security researchers** who want one open-source
security tool in the terminal instead of twenty disconnected scripts —
with scope guardrails, approval gates and honest coverage accounting that
generic scanners do not give you.


## Install

### GitHub Release — Linux (one command)

```bash
curl -fsSL https://github.com/kuh4ff/shikari/releases/latest/download/install.sh | sh
shikari version
shikari
```

The installer detects your architecture (Linux amd64/arm64), downloads the matching release archive, verifies its SHA-256
against `checksums.txt` **before** extracting, and installs per-user to
`~/.local/bin/shikari` — no `sudo`.

### GitHub Release — Windows (PowerShell)

```powershell
irm https://github.com/kuh4ff/shikari/releases/latest/download/install.ps1 | iex
shikari version
shikari
```

Windows amd64 archive, SHA-256 verified before install, per-user — no
administrator rights. The 47 linux-only catalog tools need WSL on
Windows; SHIKARI names them per tool instead of pretending they ran.

### Manual download

Every platform archive plus `checksums.txt` is on the
[releases page](https://github.com/kuh4ff/shikari/releases):
`linux_amd64`, `linux_arm64`, `windows_amd64`. Windows and Linux
only — there is no macOS build.



First run asks before downloading any external tools and verifies
downloads against their pinned SHA-256 where one exists. Payload lists are **not bundled**: on explicit consent
(`shikari payloads fetch --yes`) the mapped subset of
[PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings)
(MIT) is fetched from upstream GitHub at a pinned commit and hash-verified.

### Build from source

```bash
git clone https://github.com/kuh4ff/shikari.git
cd shikari
go build -trimpath -ldflags "-s -w" -o shikari .
./shikari version
```


Already installed? `shikari update --check` looks for a newer release;
`shikari update` applies it with your consent — checksum-verified,
rollback copy kept, config untouched. Very old builds without the
update feature need one reinstall with the script above.
See [docs/update.md](docs/update.md).

## Quickstart — your first authorised hunt

```bash
# 1. Declare scope. Nothing runs without it.
shikari init --target example.com     # writes config/scope.yaml — edit in/out of scope + rate limit

# 2. Discover the surface: subdomains, endpoints, parameters, JS bundles.
shikari discover --scope config/scope.yaml

# 3. Hunt in safe mode. Candidates + evidence land in the run directory.
shikari hunt --modules bugclasses,psw --safe

# 4. Re-confirm candidates before calling them findings.
shikari validate

# 5. Report a triager can replay.
shikari report --format md,html,sarif
```

First time? Practise on the built-in localhost target first:
`shikari twin setup` + `shikari twin serve` (127.0.0.1 only, seeded
bugs) — learn the report on a target that cannot be harmed.
Walkthrough: [docs/first-hunt.md](docs/first-hunt.md).

Use your own target, only one you are authorised to test.
`--safe` is the normal way to hunt; deeper modes add depth only — never an
approval, never a gate bypass, never on by default.

```bash
shikari tools list     # 152-tool catalog: installed / missing / linux-only
shikari tools status   # probe installed tools, repair what is broken
shikari keys list      # optional API identities (Shodan, GitHub, WPScan…)
shikari doctor         # readiness check with a fix line for every warning
```

## What it hunts

| Area | Examples |
|---|---|
| Access control | IDOR / BOLA two-account replay, broken authorisation, mass assignment |
| Injection | SQLi, SSTI, LDAP, NoSQL, command injection checks (approval-gated) |
| Client-side | DOM XSS source-to-sink taint, reflected/stored XSS candidates, CORS |
| Server-side | SSRF, open redirect, cache poisoning, request smuggling checks |
| Auth & session | JWT flaws, auth bypass patterns, session handling, OAuth checks |
| API security | GraphQL introspection & abuse checks, REST trust confusion, version diff |
| Recon | Subdomain enumeration, endpoint discovery, JS bundle mining, parameter discovery |
| Logic | Race conditions (approval-gated), price/quantity tampering patterns |

Hunters emit **candidates with evidence**; `validate` re-confirms them with
controls before they become findings. A hunter that could not run says so,
with the reason and the fix — never a silent zero.

## The 152-tool catalog

SHIKARI does not bundle third-party tools. The catalog is recipes: on your
consent, each tool is downloaded from its upstream project (prebuilt GitHub
release, pip, apt, …), SHA-256 verified where a pin exists, smoke-tested,
and only then counted
as working. Copyleft tools (for example sqlmap, GPL) stay under their own
licenses — download-on-install, never redistributed inside SHIKARI.

First run offers tiers — **core** tools for a fast start, **full** catalog
when you want everything — with progress, resume, and honest named skips
for anything your platform cannot run.

Honest counts (25 Dec 2026): in one clean fresh-Linux-amd64 run
without Go, **132 of 152** catalog tools installed and passed their
smoke test. The other 20 were then fixed and retested in staged
batches, and **all 152 distinct catalog tools have now installed
and passed verify at least once** on Linux amd64. That is staged
proof, not one single fresh run of all 152 — SHIKARI does not
claim a single-run 152/152 until that run is measured.
Per-tool detail: [docs/tools.md](docs/tools.md).

**Honest hunt coverage (30 Dec 2026):** installing is not hunting. Of
the 152 catalog tools, 68 distinct tools have actually run inside a
hunt so far (staged ledger, not one hunt); 145/152 have a specific
signal parser and 7 are generic-only (named in the report, not
hidden). Of 443 declared flows, 41 are lease-uncovered in the
all-approve Linux scenario (no provable rate cap, labelled as such),
132 are approve-gated, and 37 are manual by design.
On real targets, confirmed findings so far: 0; payable: 0. Seeded lab
targets are separate and are not counted here.

## The report bundle

Every hunt ends with a bundle you can hand to a developer or a triager:

- **report.md / HTML / SARIF** — findings, candidates, needs-review, kept separate
- **Per-tool output** — argv, exit code, duration, stdout excerpt, raw files
- **Journal** — every tool and hunter accounted: ran, skipped, blocked, with reasons
- **Coverage honesty** — what was *not* tested (auth surface, missing keys,
  linux-only tools) is named, never hidden behind a clean-looking zero
- **Payable ≠ confirmed** — severity and bounty are never claimed by the tool

## Safety and approval model

- **Scope first.** Active testing requires a scope file. Out-of-scope hosts
  are refused, not requested.
- **Destructive tests are always off.** No flag turns them on. DoS classes
  are identify-only, never findings.
- **`--approve` gates, per run.** Payload sending, GraphQL introspection,
  race bursts and exploitation-class tools need explicit approval for that
  run. Approval is never remembered into a silent default. Auto-approve is
  off by default, per-run only, and scope/banned/rate guards still stand.
- **Rate limits honoured.** The scope file carries the limit; a program's
  rules always win over a tool default.
- **Your credentials stay yours.** API keys and test-account sessions are
  stored owner-only, never printed (masked views only), validated before
  saving. Use only your own test accounts — never anyone else's data.
- **No telemetry.** No analytics, no crash reporting, no usage pings.

> ⚠️ **Dual-use disclosure.** SHIKARI is a dual-use security testing tool
> for websites you own or are explicitly authorised to test (bug bounty
> scope, own systems, labs). See [DISCLOSURE](DISCLOSURE) and
> [SECURITY.md](SECURITY.md). You are responsible for staying inside your
> authorisation.

## Architecture

```text
            ┌─────────────┐   scope.yaml   ┌──────────────┐
  target ──▶│  discover   │───────────────▶│   hunters    │ 122 built-in
            │ recon/crawl │   endpoints    │  + catalog   │ 152 external
            └─────────────┘                └──────┬───────┘
                                                  │ candidates + evidence
                                           ┌──────▼───────┐
                                           │   validate   │ benign controls
                                           └──────┬───────┘
                                                  │ confirmed / rejected
                                           ┌──────▼───────┐
                                           │ report bundle│ md · html · sarif
                                           └──────────────┘
        approval gates · rate limiter · journal · no telemetry — throughout
```

Single Go binary, terminal-first UI, deterministic engine; optional AI
advisor currently off. Sessions, checkpoints and resume are built in, so an interrupted
hunt continues instead of restarting.

## Documentation

New here? Start with the guides — each is short and honest about limits:

- [Getting started](docs/getting-started.md) — zero to first safe hunt
- [Install](docs/install.md) — Linux, Windows, manual, from source
- [Your first hunt](docs/first-hunt.md) — scope → discover → hunt → validate → report
- [The 152-tool catalog](docs/tools.md) — installing external tools, honest counts
- [Payloads](docs/payloads.md) — why lists are fetched, never bundled
- [Updating](docs/update.md) — `shikari update`, rollback, opt-out
- [Understanding reports](docs/understanding-reports.md) — candidates vs confirmed vs payable
- [FAQ](docs/faq.md) · [Troubleshooting](docs/troubleshooting.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Commands overview

Run `shikari <command> --help` for full flags.

- **Start & scope:** `init`, `tui`, `version`, `doctor`, `install-path`, `update`
- **Discover:** `discover`, `browse`, `matrix`, `graph`, `env`
- **Hunt:** `hunt`, `auto`, `flow`, `resume`, `plan`, `idor`, `race`, `api`, `proxy`, `diff`
- **Prove & report:** `validate`, `report`, `serve`, `db`
- **Accounts & tools:** `auth`, `keys`, `tools`, `payloads`, `ai`

## FAQ

**Is SHIKARI free?** Yes — Apache-2.0, free and open source.
**Does it work on Windows?** Yes, natively; 47 linux-only catalog tools need WSL there.
**Do I need API keys or AI?** No. Both are optional (AI advisor currently off; fresh install starts with 0/14 optional keys); missing pieces degrade honestly with named reasons.
**Can I use it for bug bounty?** Yes — that is what it is built for, inside program scope and rules.
**Does it send my data anywhere?** No telemetry. Only your authorised testing traffic and downloads you request.
**Where do payloads come from?** Payload lists are not bundled. On your explicit consent they are fetched from upstream PayloadsAllTheThings (MIT), pinned and hash-verified — see Install.
**Do all 152 tools install?** In staged batches, every one of the 152 has installed
and passed verify on Linux amd64 (staged batches, 25 Dec 2026);
one single fresh run measured 132/152 before the last fixes, and
a single-run 152/152 is not claimed until measured. Detail:
[docs/tools.md](docs/tools.md).
More: [docs/faq.md](docs/faq.md).
**Is it a replacement for Burp Suite?** No — it complements manual testing: SHIKARI automates recon, hunting and evidence; your manual per-endpoint testing stays yours.

## License

Apache-2.0 — see [LICENSE](LICENSE). Third-party catalog tools and payload
lists remain under their own licenses and are downloaded from upstream on
your consent, never bundled.

## Author

Built by **Kuashal ([@kuh4ff](https://github.com/kuh4ff))** — bug bounty
hunter and security researcher.
[GitHub profile](https://github.com/kuh4ff)

<div align="center">

**⭐ Star the repo if SHIKARI helps your next hunt. Happy hunting — stay in scope.**

</div>
