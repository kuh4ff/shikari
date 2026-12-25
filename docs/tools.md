# The 152-tool catalog: installing external tools

SHIKARI's 121 built-in hunters live inside the binary and need no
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

These numbers are measured, not aspirational — and they are not 152/152.
On a fresh Linux amd64 machine **without Go installed**:

- **120 of 152** catalog tools are expected to install successfully.
  That figure is the sum of separately fresh-verified install proofs,
  not one single end-to-end rerun — stated plainly so you can judge it.
  A clean single-run recount of the whole catalog is still pending:
  the latest attempt processed 94 of 152 tools before aborting on a
  disk-quota limit (66 installed OK in that partial run), so we do
  **not** claim a higher verified total yet.
- The companion `kuh4ff/shikari-tools` release (`tools-v1`) **is now
  published**. It hosts pinned, checksum-verified prebuilt binaries
  for 10 tools with no usable upstream prebuilt (cdnstrip, gf,
  hakrevdns, jsubfinder, kxss, page-fetch, secretz, sourcemapper,
  github-subdomains, gitlab-subdomains). In the partial recount
  above, 9 of those 10 installed with SHA-256 verification;
  `secretz` installed but its verify step produced no version/help
  output, so it is counted as *not yet proven*, not passing. The
  headline stays at the measured 120 until the clean recount lands.
- The rest are named, with reasons, not hidden: Go tools with no
  upstream prebuilt and no hostable binary (no upstream license,
  CGO, or needing a Go toolchain by design — the `go install`
  fallback covers many of these if you have Go), and tools whose
  install proof is still pending. The 9 Kali-apt tools (wpscan,
  theharvester, metasploit, ghidra, jadx, zaproxy, burpsuite,
  sslyze, commix) have each passed an individual fresh-install proof
  via the per-user route below; they join the headline count only
  when the single-run recount confirms the whole catalog together.

A tool that cannot install on your platform says so by name, with the
reason and the fix where one exists. A named skip is honest; a silent
zero would be a bug — report it (see [SECURITY.md](../SECURITY.md) for
gate/scope issues, GitHub issues for the rest).

## How installs work, per route

- **Prebuilt pins (70 distinct in current source):** version + asset + SHA-256 pinned in
  SHIKARI; downloaded from upstream GitHub releases and verified before
  use. 47 of these are linux/amd64-only upstream — on Windows/macOS they
  produce a named error (on Windows, WSL is the route). The 10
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
  required for the 120 above.

## Platform notes

- **Windows:** the SHIKARI binary is native. 47 catalog tools are
  linux-only; install WSL for those, or accept the named skips — hunts
  still run with everything else.
- **macOS (arm64):** linux-only upstream pins name-error per tool.
  Built-in hunters are unaffected.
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
