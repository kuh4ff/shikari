# Understanding the report bundle

The report is the product. Every hunt ends with a bundle designed so a
developer or triager can replay what happened — and so you can tell, at a
glance, what is proven, what is merely suspected, and what was never
tested. This page explains how to read it without fooling yourself.

Generate it with:

```bash
shikari report --format md,html,sarif
```

## The four buckets — keep them separate

| Bucket | Meaning | What to do |
|---|---|---|
| **Confirmed findings** | Candidate re-confirmed in `validate` with benign controls | Reproduce manually once, then file with proved impact only |
| **Candidates** | A hunter matched a pattern and attached evidence; not yet re-confirmed | Run `shikari validate`; do not file yet |
| **Needs-review** | Signals conflict or proof is incomplete; a human must look | Manual per-endpoint testing decides |
| **Rejected** | Controls showed the candidate does not hold (hard rejects and info-level advisories are counted separately) | Nothing — this bucket is the false positives you did *not* file |

Counts are **distinct** findings, deduplicated — duplicates are collapsed
and the collapse is stated, so a headline number is never inflated by
the same bug seen from five angles.

**Confirmed ≠ payable.** A confirmed finding means the behaviour is real
and reproducible. Severity, validity under a program's rules, and bounty
are the program's decision. SHIKARI never prints a severity or payout
claim as fact, and neither should your report: state the impact you
actually proved, no more.

## Coverage honesty: the "not tested" sections

A clean-looking zero is worthless if half the surface never ran. The
bundle therefore names what was **not** tested, with reasons, for
example:

- authenticated surface not covered (no test accounts provided),
- tools skipped: not installed, linux-only on your platform, or blocked
  by an approval gate you did not grant,
- payload mode degraded because lists were not fetched
  ([payloads.md](payloads.md)),
- API-key-dependent recon degraded because a key is missing,
- out-of-scope hosts refused by the scope guard.

Read these before concluding "the target is clean". Usually the honest
conclusion is "this part is clean; that part was never reached — here is
the unlock".

## Journal and per-tool output

- **Journal:** every hunter and tool accounted for — ran, skipped,
  blocked — with the reason for each skip/block. Nothing vanishes.
- **Per-tool output:** argv, exit code, duration and a stdout excerpt for
  each external tool run, with raw output files alongside. "Ran, exit 0,
  found nothing" is visibly different from "never ran".
- **Multiflow chains:** when one tool's output feeds another (for
  example subdomains → live hosts → template scan), the chain hops are
  recorded with parent linkage, so you can trace how a candidate was
  reached.
- **Approval record:** which gated arms you approved for that run, and
  which stayed off. Auto-approve state, if used, is stated — it is off
  by default and per-run only.

## Formats

- **Markdown** (`report.md`) — the human-readable bundle; start here.
- **HTML** — the same content for sharing/browsing.
- **SARIF** — for tooling that ingests standard scanner output.
- **PDF** — where generated, a print-friendly rendering of the report.

Interim reports from an unfinished run are superseded by the final
bundle; the final bundle says so, so you never file from a stale interim.

## From bundle to bug-bounty report

1. Pick a **confirmed** finding. Reproduce it manually, per-endpoint,
   with your own test accounts.
2. Write impact in plain prose: what an attacker gains, proved by your
   reproduction — not theoretical chains you did not demonstrate.
3. Steps a zero-context triager can replay exactly: requests, accounts
   (yours), expected vs actual.
4. Mask anything incidental. Never include another person's data; if you
   encountered it, stop, keep only the minimum proof the program
   requires, and disclose through the program channel.
5. Attach the relevant bundle excerpts (evidence, argv, journal lines) —
   they show your work was in scope and rate-limited.

## Red flags to check before filing

- The finding is still in **candidates** or **needs-review**. Validate
  or manually prove it first.
- The coverage section says the surface was barely reached — your
  "finding" may be the shallow end; deeper testing usually pays better.
- Counts that look inflated: check the dedup note. Distinct findings is
  the only number that matters.
- Any secret-looking string in evidence: SHIKARI masks credentials in
  output; if you ever see a full secret, treat it as a SHIKARI security
  bug and report it per [SECURITY.md](../SECURITY.md) — and rotate the
  secret.
