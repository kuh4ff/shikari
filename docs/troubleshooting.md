# Troubleshooting

Start with the built-in diagnosis — it names the problem and the fix:

```bash
shikari doctor          # readiness: PASS / WARN / FAIL, fix line per warning
shikari version         # which build you actually have
shikari tools status    # external tools: present / broken / missing
shikari payloads status # payload lists: fetched or not
```

## Install problems

**`shikari: command not found` after install (Linux/macOS)**
The binary installed to `~/.local/bin/shikari`, which is not on your
`PATH`. The installer prints the exact line; add it to your shell
profile and open a new shell:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

**Checksum mismatch during install or update**
The download does not match `checksums.txt`, so SHIKARI refused it and
your existing binary (if any) is untouched. This is the safety check
working. Retry on a clean network; if it persists, download the archive
and `checksums.txt` manually from the
[releases page](https://github.com/kuh4ff/shikari/releases), verify with
`sha256sum -c checksums.txt`, and file an issue with the version, OS and
the exact output if a fresh manual download also mismatches. Never
bypass a checksum failure by hand-installing an unverified binary.

**"Unsupported OS/architecture"**
Supported: Linux amd64/arm64, macOS arm64, Windows amd64. Intel Macs
(darwin/amd64) have no native build — use a Linux VM or build from
source ([install.md](install.md)). On Windows, use `install.ps1`, not
`install.sh`.

**Download fails / 404 / offline**
Check connectivity and any proxy. The installer and updater download
from `github.com`; corporate proxies that block GitHub Releases will
block installs, tool downloads, payload fetches and update checks alike.
Manual download from the releases page on an allowed network, then
verify checksums, is the fallback.

## First-run problems

**Doctor shows WARN/FAIL lines**
Each line carries its fix. Common ones: no scope file yet
(`shikari init --target <your authorised target>`), tools not installed
([tools.md](tools.md)), no API keys (optional — hunts run without them),
AI off (optional, off by default), update check stale/offline (a WARN,
never a FAIL; `shikari update --check` when back online).

**Bare `shikari` does not open the TUI**
Run `shikari tui` explicitly, and check you are in a real terminal (the
TUI needs a TTY). Every stage is also available as CLI commands —
`shikari --help` lists them — so a headless/SSH session loses nothing
essential.

## Tool install problems

**A tool fails to install**
Read the named reason first — SHIKARI distinguishes: no prebuilt for
your platform, Go required for the fallback (install Go, or skip the
tool), linux-only tool on Windows/macOS (WSL on Windows), missing
prerequisite (git/Node/Python — named), network/checksum failure
(retry; never hand-bypass). Then:

```bash
shikari tools verify --name <tool>
shikari tools repair
```

**"120 of 152" — why not all of them?**
Measured reality, named per tool in [tools.md](tools.md): 120 is the
sum of separately fresh-verified proofs, and a clean single-run
recount of all 152 is still pending (the latest attempt aborted at
94/152 processed on a disk-quota limit). The companion
`kuh4ff/shikari-tools` `tools-v1` release is published; the rest are
no-prebuilt / license / proof-pending cases. This is expected
behaviour, not your machine being broken.

**Kali home-apt or Node tarball route unwanted**
Both are per-user and opt-out-able:
`SHIKARI_DISABLE_KALI_HOME_APT=1`, `SHIKARI_DISABLE_NODE_TARBALL=1`.
Tools that needed those routes then report named skips instead.

**Disk space**
The full catalog is large, and some tools (browser/GUI-class scanners)
have big dependency closures. Install core first, add categories as
needed (`shikari tools install category:<cat> --yes`), and check
`shikari tools dir` for where space goes.

## Hunt problems

**"No scope" / everything refused**
Active testing requires `config/scope.yaml`. Run
`shikari init --target <target>`, edit in/out of scope and the rate
limit, and pass `--scope config/scope.yaml` where the command asks.
Out-of-scope hosts are refused by design — if a host you are authorised
for is refused, fix the scope file; do not work around the guard.

**Hunt ran but found nothing**
Read the report's coverage section before concluding the target is
clean: authenticated surface, missing tools, unfetched payloads, missing
keys and unapproved gated arms are all named there with unlocks. See
[understanding-reports.md](understanding-reports.md). Also confirm
`discover` actually found surface — hunting an empty inventory finds
empty results, honestly.

**Gated arm did not run**
Payload/exploitation-class arms need per-run `--approve` (for example
`--payloads --approve payloads`). Approval is never remembered; that is
deliberate. Destructive tests never run at all — no flag enables them.

**Hunt interrupted**
`shikari resume --safe` continues from checkpoints; completed modules
are skipped and their candidates kept.

**Rate limiting / target slowing down**
Lower the rate limit in `config/scope.yaml` to what the program allows
— program rules always win. If the target is struggling, stop and
reassess; degrading a service is out of bounds regardless of scope.

## Update problems

**`shikari update` unknown / "no remote update server"**
Your build predates self-update. Reinstall once with the install script
([install.md](install.md)); after that, `shikari update` works.

**Update check fails offline**
`shikari update --check` exits `1` and names the failure. Passive
notices stay silent offline; doctor shows a WARN with the fix command.
Nothing is broken — check again when online.

**Update applied but version looks old**
The running process keeps the old binary; open a new shell/run and check
`shikari version`. Rollback copy is `shikari.bak-prev` beside the binary
([update.md](update.md)).

## Still stuck?

File a GitHub issue with: `shikari version` output, OS/architecture, the
exact command line, what happened vs what you expected, and the relevant
doctor/journal lines. Redact cookies, tokens and API keys — masked views
only, never paste secrets into an issue. Security issues in SHIKARI
itself go through the private channel in [SECURITY.md](../SECURITY.md),
not a public issue.
