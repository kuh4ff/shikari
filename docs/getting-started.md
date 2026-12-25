# Getting started with SHIKARI

SHIKARI is a terminal-first security testing tool for systems you own or
are explicitly authorised to test: bug-bounty scope, your own applications,
and labs. One binary contains 121 built-in hunters; a separate 152-tool
catalog of external tools installs on your consent, from upstream, with
SHA-256 verification.

This page takes you from zero to a first safe hunt in about ten minutes.
Deeper pages: [Install](install.md) · [First hunt](first-hunt.md) ·
[Tools](tools.md) · [Payloads](payloads.md) ·
[Understanding reports](understanding-reports.md) · [FAQ](faq.md) ·
[Troubleshooting](troubleshooting.md)

## 1. Install

Linux / macOS:

```bash
curl -fsSL https://github.com/kuh4ff/shikari/releases/latest/download/install.sh | sh
shikari version
```

Windows (PowerShell):

```powershell
irm https://github.com/kuh4ff/shikari/releases/latest/download/install.ps1 | iex
shikari version
```

Per-user install, no `sudo` / administrator rights. The installer verifies
the release archive's SHA-256 against `checksums.txt` before extracting.
Platforms: Linux amd64/arm64, macOS arm64 (Apple Silicon), Windows amd64.
There is no Intel-Mac (darwin/amd64) build; the installer and updater say
so by name instead of failing silently. Full options, manual download and
build-from-source: [install.md](install.md).

## 2. First run

```bash
shikari
```

Bare `shikari` opens the interactive terminal UI. The first-run dashboard
shows what is ready, what is missing, and the exact fix line for every
warning — scope, tools, API keys, AI, proxy CA and OAST are each named
PASS / WARN / FAIL. Nothing is downloaded without asking you first.

Prefer the command line? Everything is scriptable:

```bash
shikari doctor        # readiness check, a fix line for every warning
shikari tools list    # 152-tool catalog: installed / missing / linux-only
shikari --help        # all commands; shikari <command> --help for flags
```

## 3. Declare scope — nothing runs without it

```bash
shikari init --target example.com
```

This writes `config/scope.yaml`. Edit it before any active testing:
in-scope hosts, out-of-scope hosts, and the rate limit from your program's
rules. SHIKARI refuses out-of-scope requests; it cannot know your program's
rules, so the scope file is where you state them.

> Use only a target you own or are authorised to test. "It was reachable"
> is not permission.

## 4. Your first hunt (safe mode)

```bash
shikari discover --scope config/scope.yaml   # subdomains, endpoints, parameters, JS
shikari hunt --modules bugclasses,psw --safe # candidates + evidence
shikari validate                             # re-confirm candidates with benign controls
shikari report --format md,html,sarif        # the bundle a triager can replay
```

`--safe` is the normal way to hunt. Deeper modes add depth only — never an
approval, never a gate bypass, never on by default. Payload sending,
exploitation-class tools and similar actions need an explicit per-run
`--approve`. Destructive tests are always off; there is no flag that turns
them on.

Step-by-step walkthrough, including a localhost practice target:
[first-hunt.md](first-hunt.md).

## 5. Optional pieces (all off until you ask)

| Piece | Command | Notes |
|---|---|---|
| External tools | `shikari tools install all --yes` | 152-tool catalog; see [tools.md](tools.md) for honest per-platform counts |
| Payload lists | `shikari payloads fetch --yes` | Not bundled; fetched from upstream, hash-verified — [payloads.md](payloads.md) |
| Wordlists/templates | `shikari provision fetch --yes` | Pinned SecLists + nuclei-templates subsets |
| API keys | `shikari keys list` | Optional identities (Shodan, GitHub, …); stored owner-only, shown masked |
| Test accounts | `shikari auth` | Your own test accounts only — never anyone else's |
| AI advisor | `shikari ai` | Optional, off by default; advises, never overrides scope or approvals |

None of these are required. Missing pieces degrade honestly: the report
names what was not tested and why, instead of showing a clean-looking zero.

## 6. Read the result honestly

A run separates **candidates** (pattern matched, evidence attached),
**confirmed findings** (re-confirmed with controls in `validate`),
**needs-review**, and **rejected**. Confirmed is not "payable" — severity
and bounty are the program's decision, and SHIKARI never claims them.
How to read every section of the bundle:
[understanding-reports.md](understanding-reports.md).

## 7. Keep it updated

```bash
shikari update --check   # notice only, downloads nothing
shikari update           # consent prompt, checksum-verified replace, rollback kept
```

Details and the one-time reinstall note for very old builds:
[update.md](update.md).

## Safety in one paragraph

Scope first, out-of-scope refused, rate limits honoured, destructive tests
always off, exploitation-class actions approval-gated per run, your
credentials stored owner-only and never printed, and **no telemetry** —
no analytics, no crash reporting, no usage pings. See
[SECURITY.md](../SECURITY.md) for the full policy and authorised-use rules.
