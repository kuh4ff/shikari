# Frequently asked questions

**Is SHIKARI free?**
Yes — Apache-2.0, free and open source. Third-party catalog tools and
payload lists keep their own licenses and are downloaded from upstream on
your consent, never bundled.

**How do I install it?**
From GitHub Releases, one command per OS — see [install.md](install.md).
That is the primary, supported route.

**Does it work on Windows?**
Yes, natively (amd64), per-user, no administrator rights. Of the 152
catalog tools, 47 are linux-only and need WSL on Windows; SHIKARI names
them per tool instead of pretending they ran. Built-in hunters are
unaffected.

**Does it work on macOS?**
No. SHIKARI is published for Windows and Linux only; there is no
macOS build, and the installer says so by name.

**Do I need Go installed?**
No. On Linux amd64 without Go, 132 of 152 catalog tools installed
in one measured clean run, and all 152 have since installed and
passed verify in staged batches (25 Dec 2026 — see
[tools.md](tools.md)).
Go only unlocks the `go install` fallback for tools with no prebuilt
binary. Building SHIKARI itself from source needs Go; installing a
release does not.

**Do all 152 tools install?**
In staged batches, yes — every one of the 152 distinct catalog tools
has installed and passed verify at least once (25 Dec 2026). One
single fresh run measured 132/152; a single-run 152/152 is not
claimed until measured. Detail and per-tool history:
[tools.md](tools.md).

**Do I need API keys or AI?**
No. Both are optional (a fresh install starts with 0 of 14 optional keys
configured). Missing keys/AI degrade honestly with named reasons in the
report; the deterministic engine runs fully without AI; the optional AI
advisor is currently off, and when enabled it can only advise — never
override scope or approvals.

**Can I use it for bug bounty?**
Yes — that is what it is built for, inside program scope and rules.
Declare scope first (`config/scope.yaml`), respect rate limits, use only
your own test accounts, validate before filing, and report only impact
you proved. See [first-hunt.md](first-hunt.md).

**Will it find payable bugs by itself?**
No tool can promise that, and SHIKARI does not claim severity or bounty.
So far on real targets: confirmed 0, payable 0 (28 Dec 2026).
It automates recon, hunting and evidence, separates candidates from
confirmed findings, and names what was not tested. Your manual
per-endpoint testing and honest impact write-up are still the difference
between a candidate and a paid report.

**Does it send my data anywhere?**
No telemetry: no analytics, no crash reporting, no usage pings. Network
traffic is your authorised testing traffic, downloads you explicitly
request (tools, payloads, updates), and the cached update check
(disable with `SHIKARI_NO_UPDATE_CHECK=1`; see [update.md](update.md)).
API keys and sessions stay on your machine, stored owner-only and shown
masked.

**Where do payloads come from?**
They are not bundled. On `shikari payloads fetch --yes`, the mapped
subset of PayloadsAllTheThings (MIT) is fetched from upstream GitHub at
a pinned commit, archive + per-file SHA-256 verified. Fetching is not
approval: payload probes still need per-run `--approve`.
See [payloads.md](payloads.md).

**What do `--safe` and `--approve` mean?**
`--safe` is the normal hunt mode. Payload sending, exploitation-class
tools, race bursts and similar arms need explicit per-run `--approve`;
approval is never remembered into a silent default, auto-approve is off
by default and per-run only, and scope/rate guards stand regardless.
Destructive tests are always off — no flag enables them.

**Is it a replacement for Burp Suite?**
No — it complements manual testing. SHIKARI automates recon, hunting,
validation and evidence; it also has a local interception proxy for
recording your own in-scope browsing. Your manual testing stays yours.

**How do I update?**
`shikari update --check` to look, `shikari update` to apply with consent
(checksum-verified, rollback kept). Very old builds without the update
feature need one reinstall via the install script. [update.md](update.md).

**A tool/hunter says "skipped" or "blocked". Is that a bug?**
Usually it is honesty working: not installed, linux-only on your OS,
approval not granted, key missing, out of scope. The journal gives the
reason and, where one exists, the fix. A skip with *no* reason, or a
zero where something should have run, is worth an issue.

**I found a security issue in SHIKARI itself. Where do I report it?**
Privately, per [SECURITY.md](../SECURITY.md) — not as a public issue with
exploit details.

**How do I contribute?**
See [CONTRIBUTING.md](../CONTRIBUTING.md): build/test commands, the
honesty rules (no fake PASS, named skips, distinct counts), and what a
good PR looks like.
