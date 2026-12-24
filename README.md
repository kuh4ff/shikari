# SHIKARI

**OWASP testing for websites you own or are explicitly authorised to test.**

SHIKARI is a single-binary, terminal-first security testing tool. It discovers
an authorised target's surface, runs a built-in set of hunters against it,
validates what it finds before calling it a finding, and writes reports you can
hand to a developer or a triager. The human should not have to do the hard
part: SHIKARI finds the problem, proves it, and only asks you when it truly
cannot decide alone.

- **121 hunters** — 60 core hunters (H01-H60), 46 bug-class hunters
  (BC01-BC46) and 15 PortSwigger-style hunters (PSW01-PSW15).
- **152-tool catalog** — optional external tools SHIKARI can install and drive
  for you, downloaded from their upstream projects onto your machine at
  install time (see [Third-party tools and licensing](#third-party-tools-and-licensing)).
- **TUI-first, CLI-complete** — type `shikari` for the interactive terminal UI,
  or drive every stage from the command line (36 top-level commands).
- **Safe by construction** — scope file first, out-of-scope requests refused,
  destructive tests always off, exploitation-class actions approval-gated
  per run. See [Safety and approval model](#safety-and-approval-model).
- **No telemetry. None.** SHIKARI sends no usage data, analytics or crash
  reports anywhere. The only network traffic it makes is the testing traffic
  you point at your authorised target, plus downloads you explicitly request
  (tool installs, updates).
- **AI is optional and off by default.** The core runs 100% without AI using a
  deterministic rule engine. See [AI (optional)](#ai-optional).

> **Authorised use only.** Only test systems you own or have explicit written
> permission to test (for example, a bug-bounty program whose scope includes
> the target, or a signed penetration-testing engagement). You are responsible
> for staying inside that authorisation. See [SECURITY.md](SECURITY.md).

---

## Install

```bash
npm i -g shikari-cli
shikari
```

First run asks before downloading any external tools and verifies every
download by SHA-256. Payload lists are not bundled; on explicit consent
(`shikari payloads fetch --yes`) they are fetched from upstream GitHub
(PayloadsAllTheThings, MIT) at a pinned commit and hash-verified.

SHIKARI installs per-user. No administrator / `sudo` rights are needed on any
platform, and uninstalling removes the binary and the `PATH` entry it added.

> Release downloads are published on the project's GitHub Releases page.
> Every archive is listed in `checksums.txt` (SHA-256) next to it. The
> install scripts below verify that checksum before extracting anything.
> Prefer to inspect first? Download the script, read it, then run it — that
> works too, and is the recommended habit for any `curl | sh`-style installer.

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/kuh4ff/shikari/main/install.ps1 | iex
```

<!-- RELEASE-PLACEHOLDER: replace kuh4ff and the script URL with the real
     public repository before publishing. The script itself pins a version
     and verifies the release checksum; see install.ps1. -->

This installs to `%LOCALAPPDATA%\Programs\shikari\`, adds that directory to
your **user** `PATH` (no admin), verifies the entry, and tells you to open a
**new terminal** — already-open terminals keep the old `PATH`. Then:

```powershell
shikari version
shikari
```

Manual alternative: download `shikari_<version>_windows_amd64.zip` (or
`_arm64`) and `checksums.txt` from Releases, verify the hash, unzip anywhere,
and add the folder to your user `PATH` (Settings > Environment Variables), or
run `shikari install-path` from the unzipped folder for exact steps.

```powershell
Get-FileHash .\shikari_<version>_windows_amd64.zip -Algorithm SHA256
# compare with the matching line in checksums.txt
```

Windows SmartScreen note: until a release build has accumulated reputation
(or is code-signed), Windows may show "Windows protected your PC" for a
downloaded binary. Verify the SHA-256 against `checksums.txt` first; only
then choose *More info > Run anyway*. Never disable Defender or SmartScreen
to run SHIKARI — if Defender flags a verified release binary, that is a
false positive worth reporting (see SECURITY.md), not a reason to turn
protection off.

### macOS / Linux

```sh
curl -fsSL https://raw.githubusercontent.com/kuh4ff/shikari/main/install.sh | sh
```

<!-- RELEASE-PLACEHOLDER: replace kuh4ff and the script URL with the real
     public repository before publishing. -->

This installs to `~/.local/bin/shikari`, verifies the release checksum before
extracting, and checks that `~/.local/bin` is on your `PATH`. If it is not,
the script prints the exact line to add to your shell profile
(`~/.bashrc`, `~/.zshrc`, ...) and does not edit your profile silently. Open a
new terminal (or `source` your profile), then:

```sh
shikari version
shikari
```

Manual alternative: download `shikari_<version>_<os>_<arch>.tar.gz` and
`checksums.txt` from Releases, verify, extract, and put the binary somewhere
on your `PATH`:

```sh
sha256sum -c checksums.txt --ignore-missing   # Linux
shasum -a 256 -c checksums.txt                # macOS (check the line for your archive)
tar -xzf shikari_<version>_linux_amd64.tar.gz
install -m 0755 shikari ~/.local/bin/shikari
```

### Package managers

Prepared manifests for winget, Scoop and Homebrew live in
[`manifests/`](manifests/) and are submitted per release. Once published:

```powershell
winget install shikari        # Windows, per-user scope, no admin
scoop install shikari         # Windows (project bucket)
```

```sh
brew install kuh4ff/tap/shikari   # macOS / Linux (project tap)
```

<!-- RELEASE-PLACEHOLDER: replace kuh4ff; do not advertise a channel here
     until its manifest is actually accepted/published. -->

If you installed through a package manager, update through that manager
(`winget upgrade`, `scoop update`, `brew upgrade`) so it stays the single
source of truth for the binary on your `PATH`.

### Build from source (developers)

Requires a current Go toolchain:

```sh
git clone https://github.com/kuh4ff/shikari.git
cd shikari
go build -trimpath -ldflags "-s -w" -o shikari .
./shikari version
```

An unstamped source build honestly reports itself as a development build
(`0.1.0-phase0`, `build: dev (unknown)`); release builds are stamped with
their semantic version, commit and build date.

### Uninstall

Windows (removes the install directory and the user `PATH` entry it added;
your scan data and config are left alone):

```powershell
irm https://raw.githubusercontent.com/kuh4ff/shikari/main/install.ps1 -OutFile install.ps1
.\install.ps1 -Uninstall
```

macOS / Linux:

```sh
./install.sh --uninstall     # removes ~/.local/bin/shikari
```

Manual `PATH` undo, if you added it yourself: Windows — remove
`%LOCALAPPDATA%\Programs\shikari` from the user `Path` variable
(Settings > Environment Variables); macOS/Linux — delete the
`~/.local/bin` line the installer told you to add, if you added one for
SHIKARI. Open a new terminal afterwards. Deleting your SHIKARI working
directory (scope, sessions, runs, reports) is a separate, manual step —
uninstall never touches it.

---

## Quickstart

```sh
shikari            # interactive TUI (dashboard, wizard, live scan screen)
shikari --help     # every command
shikari version    # version, build, hunter census
```

A first authorised scan from the CLI:

```sh
# 1. Declare scope. Nothing runs without it.
shikari init --target example.com        # writes config/scope.yaml; edit it:
                                         # in_scope, out_of_scope, rate_limit

# 2. Discover the surface (ports, subdomains, endpoints).
shikari discover --scope config/scope.yaml

# 3. Hunt, safe mode. Candidates + evidence are written to the run dir.
shikari hunt --modules bugclasses,psw --safe

# 4. Re-confirm candidates before calling them findings.
shikari validate

# 5. Report.
shikari report --format md,html,sarif
```

Use your own target in place of `example.com`, and only one you are
authorised to test. `--safe` is the normal way to hunt; `--aggressive` adds
depth only — it is never an approval, never a gate bypass, and never on by
default.

Optional external tools and API keys make some hunters stronger; missing
ones degrade honestly (that hunter reports "not run" with the reason and the
exact fix), they never silently report zero:

```sh
shikari tools list        # 152-tool catalog: installed / missing / linux-only
shikari tools status      # probe installed tools, repair what is broken
shikari keys list         # which optional API identities are configured
shikari env list          # per-class hunter readiness
```

---

## Commands overview

Run `shikari <command> --help` for full flags. Grouped by job:

**Start and scope**
`init` (write `config/scope.yaml`), `tui` (interactive UI; `wizard`, `auth`,
`live` sub-views), `version`, `install-path` (exact steps to make `shikari`
a global command), `update` (self-update check/apply with backup, self-verify
and automatic rollback on regression), `truth` (plan-vs-code coverage and
self-scan checks).

**Discover**
`discover` (ports, subdomains, endpoints -> inventory/graph/coverage),
`browse` (headless-browser crawl: real network calls, DOM sinks, JS-bundle
endpoints; forms are never submitted), `matrix` (endpoint x role baseline),
`graph` (query the asset graph), `env` (hunter environment readiness/setup).

**Hunt**
`hunt` (run hunters -> candidates + evidence), `auto` / `flow` (full pipeline
per target: discover -> hunt -> validate -> report), `resume` (continue an
interrupted hunt from checkpoints), `plan` (ranked hypothesis list;
`--dry-run` sends nothing), `h16` (JS source-to-sink taint report),
`idor` (two-account authorisation replay), `race` (concurrency testing,
`--approve race` required), `diff` (differential/blind detection),
`api` (GraphQL / mass-assignment / version-diff / REST trust confusion),
`proxy` (loopback interception proxy recording in-scope traffic),
`burp` (local Burp MCP handshake, HAR fallback), `twin` (localhost seeded
test target with known issues and clean routes that must not flag).

**Prove and report**
`validate` (re-confirm candidates into findings), `report`
(Markdown / HTML / SARIF), `serve` (read-only local dashboard over scan
outputs), `db` (shared SQLite store status/import), `h1` (show the
bug-bounty identification header requests carry; `--dry-run` sends nothing).

**Accounts, keys, tools**
`auth` (test-account cookie store: add/import/list/test/remove; values never
printed, masked views only), `keys` (optional API credential store:
list/test/add/remove/rotate/fix-perms/import), `tools` (catalog
list/install/verify/status/repair), `ai` (optional AI layer status/plan).

---

## Safety and approval model

SHIKARI is built so that the dangerous thing is never the default thing:

- **Scope first.** Active testing requires a scope file naming the target,
  what is in scope and what is out of scope. Out-of-scope hosts are refused,
  not requested. The proxy forwards out-of-scope traffic untouched and never
  records it; the browser crawl counts and reports what it skipped as
  out of scope.
- **Destructive tests are always off.** There is no flag that turns them on.
  Denial-of-service classes are identify-only and are never emitted as
  findings.
- **`--approve` gates, per run.** Exploitation-class actions need explicit
  approval for that run: payload sending (`--payloads --approve payloads`),
  GraphQL introspection (`--approve graphql`), race bursts
  (`--approve race`, plus an allow-list for payment operations), stored /
  OAST / mass-assignment arms, browser link-clicking, and similar. Without
  the matching `--approve`, that action does not happen. Approval is never
  remembered into a silent default.
- **Rate limits are honoured.** The scope file carries a rate limit and
  SHIKARI refuses configurations above its safe ceiling. Stay inside your
  program's rules as well — a program's limit always wins over a tool default.
- **Candidates are not findings.** Hunters emit candidates with evidence;
  `validate` re-confirms them (including control/negative checks) before
  they become findings. A hunter that could not run says so, with the reason.
- **Your credentials stay yours.** API keys are stored owner-only (0600 on
  Unix; owner-only ACL on Windows, applied on save and verified), session
  and key values are never printed (masked / last-4 views only), and keys
  are saved only after live validation passes. Use only your own test
  accounts — never anyone else's account, email or data.
- **Help never executes.** `shikari <command> --help` prints help. It does not
  scan, delete, repair, serve or probe. (This is regression-tested; it is
  exactly the kind of bug a security tool must not have.)

---

## AI (optional)

AI is **off by default** and the core is fully functional without it:
discovery, hunters, validation and reporting run on a deterministic rule
engine. If you configure an AI provider, it is advisory only — it can draft
a plan (`shikari ai --plan`, writes a draft file) or help correlate results,
but it never sends requests on its own and never overrides scope or
`--approve` gates.

Configuration is via environment variables (`SHIKARI_AI_PROVIDER`,
`SHIKARI_AI_MODEL`, `SHIKARI_AI_BASE_URL`, `SHIKARI_AI_API_KEY`) and
`config/ai.yaml` (`enabled: true` to opt in). `shikari ai status` tells you
honestly whether the configured endpoint actually answered; if it did not,
SHIKARI says `AI: OFF` with the reason and falls back to the deterministic
engine. `shikari ai --off` disables AI for that invocation only and reports
the real config state. Treat any third-party AI endpoint as not private:
do not send it target data you would not send to that provider directly.

## API keys (optional)

Some catalog tools and recon sources work better with API keys (for example
Shodan, GitHub, WPScan). SHIKARI tracks 15 key identities; all are optional.
Without a key, the affected source is skipped with a stated reason and the
rest of the hunt proceeds. Manage them with `shikari keys add <identity>`
(validated live before saving), `shikari keys list`, `shikari keys test --all`
and `shikari keys fix-perms` (re-apply owner-only permissions). Never paste
keys into chat, issues or reports — enter them at the local prompt only, and
rotate any key that has been exposed anywhere.

## Windows and linux-only tools

SHIKARI itself runs natively on Windows, macOS and Linux. Of the 152 catalog
tools, 47 are linux-only (they ship as Linux binaries/packages). On Windows
those tools need WSL or a Linux machine; SHIKARI says so per tool instead of
pretending:

```text
nikto ... linux-only (platforms: linux/amd64; method apt - Linux binaries
cannot run on windows) - install WSL or Linux to run linux-only tools
(run: wsl --install, then install a distro)
```

Install a distro with `wsl --install` (add `--location <path>` to put it on a
drive with room), then install only the packages you need inside it — a
security distro's full metapackage is many gigabytes and is not required.
Hunters that depend on a missing linux-only tool report "not run" with the
fix; everything else runs normally. On Linux, those same tools install
through the catalog like any other.

## Third-party tools and licensing

SHIKARI does **not** bundle third-party tools in its release archives. The
catalog is a list of recipes: when you run `shikari tools install <name>`,
the tool is downloaded from its upstream project (Go module, pip package,
GitHub release, apt package, ...) onto your machine, under that tool's own
license. This is deliberate: several well-known tools are copyleft-licensed
(for example sqlmap is GPL-2.0-or-later), and redistributing them inside
SHIKARI's own archive would create licensing obligations for everyone who
mirrors it. Download-on-install keeps each tool under its own license, keeps
SHIKARI's archive small, and means you always get the upstream build.
Review a tool's license before using it commercially; SHIKARI's license
(below) covers SHIKARI itself, not the catalog tools.

## Telemetry

**None.** No analytics, no crash reporting, no update pings with identifiers,
no "anonymous usage statistics". `shikari update --check-only` contacts only
the release source you configured, when you run it. If telemetry is ever
proposed, it will be opt-in only and documented here first.

## License

<!-- LICENSE-PLACEHOLDER: the project owner must choose and add a LICENSE
     file (MIT / Apache-2.0 / GPL-3.0 are the usual options for tools in
     this class) before public release. Until a LICENSE file exists, the
     code is all-rights-reserved by default and must not be redistributed.
     Do not publish this README with this placeholder unresolved. -->

See the `LICENSE` file in this repository. Third-party catalog tools remain
under their own licenses (see above).

## Reporting problems

- Bug in SHIKARI, or a security issue in SHIKARI itself: see
  [SECURITY.md](SECURITY.md).
- A finding SHIKARI produced about your target: that belongs to the target's
  owner / bug-bounty program, through their channel — not in this repo's
  issues. Never paste other people's data, session cookies or API keys into
  an issue.
