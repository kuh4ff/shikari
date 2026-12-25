# Payloads and provisioning

Payload lists, wordlists and scanner templates are **not bundled** with
SHIKARI. The download contains the binary, `LICENSE`, `DISCLOSURE` and
`NOTICE.md` — nothing else. Lists are fetched from their upstream
projects, at pinned commits, with hash verification, only when you
explicitly ask.

## Payload lists (PayloadsAllTheThings)

```bash
shikari payloads status        # fetched or not, where, which pin
shikari payloads fetch         # prints the plan; downloads NOTHING
shikari payloads fetch --yes   # actually fetch, with your consent
```

- Source: [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings)
  (MIT), fetched directly from upstream GitHub at a pinned commit. SHIKARI
  does not redistribute it; you download it from the project itself, and
  its `LICENSE` comes with the fetch.
- Integrity, two layers: the whole archive's SHA-256 is pinned, and every
  kept file's SHA-256 is in a manifest embedded in the binary. Any
  mismatch refuses the install and deletes the partial download.
- Only the registry-mapped subset is kept: 29 payload files + `LICENSE`
  (30 files, about 261 KB kept from a one-time ~22 MB archive download).
  Unmapped upstream content never lands on your disk.
- Cache location: `~/.local/share/shikari/payloads/<commit>/…`
  (override with `SHIKARI_PAYLOADS_DIR`).

Fetching is never automatic: no install script does it, and a hunt never
downloads payloads on its own. And **fetching is not approval** — payload
probes still need the per-run gate, inside a declared scope:

```bash
shikari hunt --payloads --approve payloads --safe
```

Without `--approve payloads`, nothing payload-shaped is sent, fetched or
not.

### Offline / not fetched

If payloads are not fetched (or a fetch fails offline), payload mode is
**named-degraded** in output and reports — never a fake empty result.
Built-in generated probes inside the binary still work. `shikari payloads
status` always tells you the true state.

### Updates to the pin

The upstream commit pin changes only with a new SHIKARI version, after
the subset is re-reviewed and the manifest regenerated. Upstream changes
can never slip in silently: a changed archive fails its hash and is
refused.

## Wordlists and templates (provision)

```bash
shikari provision status
shikari provision fetch          # plan only
shikari provision fetch --yes    # fetch with consent
```

Same model: pinned subsets of SecLists wordlists (web-content common, DNS
subdomains, parameter names) and nuclei-templates (http/dast/helpers),
both MIT, fetched from upstream GitHub at pinned commits into the
per-user cache, per-file hash-verified. Some tuned scan flows need these
provisioned; until then they report an honest named gap instead of
running with empty lists.

## Why not bundle them?

Three reasons, all in your interest:

1. **Licensing stays clean.** Upstream lists keep their own licenses and
   notices, fetched from the source — no redistribution questions.
2. **You consent to what lands on your disk.** A security tool should not
   silently drop payload corpora on a machine; you ask, then it fetches,
   verified.
3. **Integrity is pinned.** A known commit + archive hash + per-file
   manifest beats "whatever was in the tarball".

The same consent model applies to external tools: [tools.md](tools.md).
