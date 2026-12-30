# The 152-tool catalog: installing external tools

SHIKARI's 122 built-in hunters live inside the binary and need no
downloads. Separately, SHIKARI catalogues **152 external tools** hunters
already trust — subdomain enumeration, crawling, fuzzing, template
scanners and more — as *recipes*, not bundles:

- Nothing third-party is inside the SHIKARI download.
- On your consent, each tool is fetched from its **upstream project**
  (prebuilt GitHub release, pip, apt, git, …), **SHA-256 verified** where a
  pin exists, smoke-tested, and only then counted as working.
- Copyleft tools (for example sqlmap, GPL) stay under their own licenses:
  download-on-install from upstream, never redistributed inside SHIKARI.
- Installs are per-user wherever the route allows — no `sudo` for the
  normal paths. A working system binary already on your `PATH` counts as
  installed, and is noted as such.

## Commands

```bash
shikari tools list                       # catalog: installed / missing / linux-only
shikari tools list --missing             # only what is not installed
shikari tools list --category <cat>      # one category
shikari tools install <name> --yes       # one tool
shikari tools install category:<cat> --yes
shikari tools install all --yes          # the full catalog
shikari tools status                     # probe installed tools
shikari tools verify [--name X]          # verify binaries actually work
shikari tools repair                     # fix what is broken
shikari tools dir                        # where tools live on disk
shikari tools pipelines [name]           # declared tool pipelines/chains
```

Without `--yes`, install prints the plan and downloads nothing. First run
of bare `shikari` also offers tool tiers (core first, full catalog when
you want everything) with progress and resume.

**Start with core, not all.** The core set installs fast and covers the
common recon chain; install the full catalog when you know you want it —
it is a large download and some tools are big.

## Honest install counts (Linux amd64, no Go toolchain)

One naming note: `binaryMismatch 14` in census output means 14 flows
whose catalog tool name differs from the actual binary they invoke
(for example `exploitdb` -> `searchsploit`, `httpie` -> `http`) — a
naming difference, not 14 broken tools.

These numbers are measured, not aspirational. On a fresh Linux
amd64 machine **without Go installed**:

- **132 of 152** catalog tools install successfully — measured in
  one clean end-to-end run on fresh Linux amd64 without Go, Node or
  npm (25 Dec 2026, all 152 processed): 63 prebuilt, 42 apt, 14 pip,
  7 git, 6 github-release. The 20 failures from that run are named
  below.
- **Staged update (25 Dec 2026):** those 20 were fixed and retested
  in staged batches (140 -> 143 -> 149 -> 152 distinct), and **all
  152 distinct catalog tools have now installed and passed verify
  at least once** on Linux amd64 — including burpsuite, ghidra and
  metasploit via chunked apt download. This is staged proof across
  batches, **not** one single fresh run of all 152; a single-run
  152/152 claim is not made until that run is measured.
- The companion `kuh4ff/shikari-tools` release (`tools-v1`) **is now
  published**. It hosts pinned, checksum-verified prebuilt binaries
  for 10 tools with no usable upstream prebuilt (cdnstrip, gf,
  hakrevdns, jsubfinder, kxss, page-fetch, secretz, sourcemapper,
  github-subdomains, gitlab-subdomains). In the measured run all
  10 installed with SHA-256 verification, `secretz` included.
- The 20 that did not install in that run, by name: 7 pinned
  binaries not yet published to the companion release (gotator,
  sdlookup, subzy, SubOver, hakrawler, shortscan, s3enum — expected
  to pass once published); 6 needing the opt-in Go bootstrap, which
  was disabled for the no-Go measurement (subEX, sigsubs, getJS,
  hakip2host, jsluice, govulncheck); nikto and john (Ubuntu stock
  builds fail the capability probe — moved to the Kali subset, john
  retested OK, nikto relocation proof pending); metasploit and
  urlcrazy (ruby-stack mix, since fixed and retested OK); and
  dnsrecon, feroxbuster, retire (network download failures, no code
  verdict). Retest passes are **not** folded into the 132 — the
  headline stays the single measured run.

A tool that cannot install on your platform says so by name, with the
reason and the fix where one exists. A named skip is honest; a silent
zero would be a bug — report it (see [SECURITY.md](../SECURITY.md) for
gate/scope issues, GitHub issues for the rest).

## How installs work, per route

- **Prebuilt pins (70 distinct in current source):** version + asset + SHA-256 pinned in
  SHIKARI; downloaded from upstream GitHub releases and verified before
  use. 47 of these are linux/amd64-only upstream — on Windows they
  produce a named error (WSL is the route). The 10
  companion-hosted tools have multi-platform assets prepared
  (page-fetch: Linux only); the companion `tools-v1` release that
  hosts them is published, and the clean catalog recount is pending
  (see honest counts above).
- **pip:** Python tools install into a per-user environment; pip is
  bootstrapped without `sudo` if missing.
- **apt:** system packages where available. On Debian/Ubuntu-family
  systems, a set of Kali-only packages can install into a **per-user
  home-directory apt state** — no `sudo`, no writes to `/etc/apt`;
  system versions win where both exist. Opt out with
  `SHIKARI_DISABLE_KALI_HOME_APT=1`.
- **GitHub release / git:** version-pinned, checksum-pattern verified
  where upstream publishes checksums.
- **Node tools:** if Node is missing, a pinned per-user Node tarball can
  be fetched for the tools that need it. Opt out with
  `SHIKARI_DISABLE_NODE_TARBALL=1`.
- **Go fallback:** if you have Go installed, Go tools without a usable
  prebuilt can build via `go install`. Without Go, they are named
  blocked with that exact reason — installing Go is optional, never
  required for the prebuilt/pip/apt/git routes above.

## Platform notes

- **Windows:** the SHIKARI binary is native. 47 catalog tools are
  linux-only; install WSL for those, or accept the named skips — hunts
  still run with everything else.
- **macOS:** not supported — no macOS build is published.
  Windows and Linux only.
- **Linux arm64:** SHIKARI itself ships for arm64; catalog prebuilt pins
  are primarily linux/amd64, so expect more named skips than on amd64.

## Keeping tools healthy

```bash
shikari tools status    # what is present and working
shikari tools repair    # re-provision broken entries
shikari doctor          # overall readiness, fix line per warning
```

Tool output in every hunt report carries argv, exit code and duration, so
a tool that ran and found nothing is distinguishable from a tool that
never ran. See [understanding-reports.md](understanding-reports.md).
