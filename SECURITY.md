# Security Policy

## Reporting a vulnerability in SHIKARI

If you find a security issue in SHIKARI itself — for example a scope
bypass, an `--approve` gate that does not gate, credential leakage into
logs or reports, unsafe handling of downloaded tools/payloads, a checksum
check that can be skipped, or a help/flag form that executes something it
should not:

1. **Do not open a public issue with exploit details.**
2. Report privately through GitHub's private vulnerability reporting for
   this repository: **Security → Report a vulnerability**
   (https://github.com/kuh4ff/shikari/security/advisories/new).
3. Include: SHIKARI version (`shikari version` output), OS/architecture,
   the exact command line, what happened, what you expected, and a
   minimal reproduction against a target you own — the built-in `twin`
   localhost target or a local lab is ideal. Redact cookies, tokens and
   API keys; masked views only.
4. Please allow a reasonable fix window before public disclosure. You
   will be credited in the changelog unless you ask not to be.

Findings about a *target you tested with SHIKARI* do not belong here.
Report those to the target's owner or bug-bounty program through their
channel, and never include another person's data in a report to this
project.

## Supported versions

Fixes land in the latest GitHub Release. `shikari update --check` tells
you whether you are current; `shikari update` applies the latest release
with checksum verification and a rollback copy. Very old builds without
the update feature should be reinstalled once from the releases page —
see [docs/update.md](docs/update.md).

## Authorised use and scope ethics

SHIKARI is a dual-use security testing tool for systems you own or are
explicitly authorised to test. That authorisation is the whole ballgame:

- Get permission before testing anything you do not own: a bug-bounty
  program scope that includes the target, or a signed engagement. "It
  was reachable" is not permission.
- Declare scope in `config/scope.yaml` before running anything active,
  keep `out_of_scope` honest, and respect the program's rate limits and
  rules of engagement over any tool default. SHIKARI refuses out-of-scope
  requests and caps its rate, but it cannot know your program's rules —
  you can.
- Destructive tests are always off in SHIKARI and denial-of-service
  classes are identify-only. Do not work around that. If a test could
  degrade a service or destroy data, it does not get run.
- Exploitation-class actions require per-run `--approve`. Approving is a
  decision, not a formality: know what the arm does before you approve
  it. Auto-approve is off by default, per-run only, and scope/banned/
  rate guards still stand when it is on.
- Use only your own test accounts. Never test with, against, or through
  another person's account, email, session or data. If you encounter
  other people's data during authorised testing, stop, do not download
  or retain it beyond the minimum proof your program requires, mask it
  in reports, and disclose through the program channel.
- A candidate is not a finding. Validate before you report, and report
  only impact you actually proved. Confirmed is not payable; severity
  and bounty are the program's decision.

Misuse of this tool against systems without authorisation may be
unlawful. The maintainers do not condone it and will not help with it.
See also [DISCLOSURE](DISCLOSURE).

## Credential handling

How SHIKARI treats secrets, and what it expects from you:

- API keys (`shikari keys`) are stored owner-only: mode `0600` on Unix,
  an owner-only ACL on Windows (applied on save and verified;
  `shikari keys fix-perms` re-applies it). Loading warns loudly if
  permissions have become broad. Treat the session store (`shikari auth`)
  with the same care and keep your SHIKARI directory private to your
  user account.
- Secret values are never printed. List/test views are masked (last-4 at
  most), JWT decoding redacts the signature, and evidence/report writers
  mask credentials. If you ever see a full secret in output, that is a
  security bug: report it as above, and rotate the secret.
- API keys are saved only after live validation passes, so a typo does
  not silently become a stored broken credential.
- Enter keys and cookies only at SHIKARI's local prompts. Never paste
  them into chat, issues, pull requests, screenshots or reports.
  Anything pasted anywhere is exposed: rotate it at the vendor, then
  re-add it locally.
- AI provider keys come from environment variables
  (`SHIKARI_AI_API_KEY` and friends), not from files in the repo. Treat
  any third-party AI endpoint as not private; AI is optional and off by
  default, and it never overrides scope or approvals.
- The local proxy CA private key (`config/shikari-ca-key.pem`) can mint
  certificates your browser trusts. Guard it like a password, install
  the CA only in a browser/profile you use for testing, and remove it
  when you are done with a machine. Never commit it — it is gitignored,
  keep it that way.

## Supply-chain integrity

- Release archives are SHA-256 verified against `checksums.txt` before
  extraction, by the installers and by `shikari update`. A mismatch — or
  a missing checksum entry — is a refusal, never a warning you can click
  through.
- External catalog tools and payload lists are **not bundled**. They are
  downloaded from their upstream projects on your explicit consent,
  version/commit pinned and hash-verified where pins exist, each under
  its own license. See [docs/tools.md](docs/tools.md) and
  [docs/payloads.md](docs/payloads.md).
- No telemetry: no analytics, no crash reporting, no usage pings. The
  only background network behaviour is the cached update check
  (24-hour TTL), disable-able with `SHIKARI_NO_UPDATE_CHECK=1`.
