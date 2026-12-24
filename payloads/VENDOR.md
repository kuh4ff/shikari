# Vendored payload data — provenance note

This note lives in `payloads/` (SHIKARI's own directory) on purpose: the
vendored tree itself (`third_party/payloads-all-the-things/`) is kept
pristine, byte-identical to the upstream commit, and is never edited.

- **Source:** https://github.com/swisskyrepo/PayloadsAllTheThings
- **Cloned:** 2026-11-22, `git clone --depth 1`
- **Commit:** `08ea40e77db3f42ef8f20c65196f3936a19b6c86`
- **Size:** 22M
- **License:** MIT (Copyright (c) 2019 Swissky) — see `LICENSE` in the
  vendored tree. The MIT notice must be preserved in any redistribution.
- **What it is:** a public collection of web pentest payload lists,
  organised by vulnerability class (directory names only are catalogued
  in `payloads/registry.yaml`; no payload contents are copied anywhere
  in this repo).

## Status: ACTIVE (2026-11-22)

The user confirmed in plain words on 2026-11-22 13:03 IST: "Ha abhi
sabh kuch tool me dal aur run hona chiye real aur sahi se professional
way me aur next phase start kar aur deep.me ja". That lifted the
quarantine. What was done under that confirmation:

- Loader implemented (`core/payloads`, per `plan/24` §4): registry-mapped
  files only, name rules, per-line content denylist, dedup by SHA-256.
- H55 updated: the vendored path is the single recorded exception
  (loader only); any other external payload-list reference is flagged.
- Live-tested on kuashal.tech the same day: 4,226 safe payloads loaded
  (H13 1125, H14 17, H15 305, H16 2157, sqli 587, ssti 35; 8 lines
  dropped by the denylist, 70 of 105 ssti.fuzz lines dropped).

Standing rules that do NOT change with activation:

- Payload file CONTENTS are never read into chat, reports, logs, or
  tool output; the loader reads them from disk at runtime only.
- Nothing inside the vendored tree is ever executed (no .py, no
  binaries, no XSLT); the tree stays pristine, byte-identical to the
  upstream commit.
- Payloads go only to in-scope URLs, only via scope-allowed methods,
  only with `--payloads --approve payloads`; hits are candidates, never
  findings.

## What was done under quarantine (2026-11-22, before confirmation)

Directory/category/file NAME listings only (plain viewing, no
contents), the registry mapping in `payloads/registry.yaml`, and the
design + boundary-flip record in `plan/24-PAYLOAD-INTEGRATION.md`.
No payload was read, sent, or tested before the confirmation.
