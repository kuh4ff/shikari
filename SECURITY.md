# Security Policy

## Reporting a vulnerability in SHIKARI

If you find a security issue in SHIKARI itself (for example: scope bypass,
an `--approve` gate that does not gate, credential leakage into logs or
reports, unsafe handling of downloaded tools, or a help/flag form that
executes something it should not):

1. **Do not open a public issue with exploit details.**
2. Report privately through the repository's private vulnerability reporting
   channel (GitHub Security Advisories: *Security > Report a vulnerability*)
   <!-- RELEASE-PLACEHOLDER: enable private vulnerability reporting on the
        public repo, or replace this with a dedicated security contact
        address the owner controls. Do not publish a personal inbox here
        without the owner's explicit decision. -->
3. Include: SHIKARI version (`shikari version` output), OS, the exact command
   line, what happened, what you expected, and a minimal reproduction against
   a target you own (the built-in `twin` localhost target or a local lab is
   ideal). Redact cookies, tokens and API keys — masked views only.
4. Please allow a reasonable fix window before public disclosure. You will be
   credited in the changelog unless you ask not to be.

Findings about a *target you tested with SHIKARI* do not belong here. Report
those to the target's owner or bug-bounty program through their channel, and
never include another person's data in a report to this project.

## Authorised use and scope ethics

SHIKARI is a testing tool for systems you own or are explicitly authorised
to test. That authorisation is the whole ballgame:

- Get permission in writing before testing anything you do not own: a
  bug-bounty program scope that includes the target, or a signed engagement.
  "It was reachable" is not permission.
- Declare scope in `config/scope.yaml` before running anything active, keep
  `out_of_scope` honest, and respect the program's rate limits and rules of
  engagement over any tool default. SHIKARI refuses out-of-scope requests
  and caps its rate, but it cannot know your program's rules — you can.
- Destructive tests are always off in SHIKARI and denial-of-service classes
  are identify-only. Do not work around that. If a test could degrade a
  service or destroy data, it does not get run.
- Exploitation-class actions require per-run `--approve`. Approving is a
  decision, not a formality: know what the arm does before you approve it.
- Use only your own test accounts. Never test with, against, or through
  another person's account, email, session or data. If you encounter other
  people's data during authorised testing, stop, do not download or retain
  it beyond the minimum proof your program requires, mask it in reports, and
  disclose through the program channel.
- A candidate is not a finding. Validate before you report, and report only
  impact you actually proved.

Misuse of this tool against systems without authorisation may be unlawful.
The maintainers do not condone it and will not help with it.

## Credential handling

How SHIKARI treats secrets, and what it expects from you:

- API keys (`keys`) are stored owner-only: mode 0600 on Unix, an owner-only
  ACL on Windows (applied on save and verified; `shikari keys fix-perms`
  re-applies it). Loading warns loudly if permissions have become broad.
  Treat the session store (`auth`) with the same care as the keys file and
  keep your SHIKARI directory private to your user account.
- Secret values are never printed. List/test views are masked (last-4 at
  most), JWT decoding redacts the signature, and evidence/report writers are
  expected to mask credentials — if you ever see a full secret in output,
  that is a security bug: report it as above.
- API keys are saved only after live validation passes, so a typo does not
  silently become a stored broken credential.
- Enter keys and cookies only at SHIKARI's local prompts. Never paste them
  into chat, issues, pull requests, screenshots or reports. Anything pasted
  anywhere is exposed: rotate it at the vendor, then re-add it locally.
- AI provider keys come from environment variables
  (`SHIKARI_AI_API_KEY` and friends), not from files in the repo. Treat any
  third-party AI endpoint as not private.
- The local proxy CA private key (`config/shikari-ca-key.pem`) can mint
  certificates your browser trusts. Guard it like a password, install the CA
  only in a browser/profile you use for testing, and remove it when you are
  done with a machine.
- Downloaded catalog tools are fetched from their upstream projects at
  install time and run with your privileges. SHIKARI verifies what it can
  (checksums where upstream publishes them, probe-before-trust status
  checks), but you should still only install tools you intend to run, and
  review upstream projects you do not recognise.

## Release integrity

Release archives are published with a `checksums.txt` (SHA-256) and the
install scripts verify the checksum before extracting. Verify manually if
you download by hand (commands are in the README). If a checksum does not
match, do not run the binary — re-download from the official release page,
and report a persistent mismatch through the private channel above.
Never disable Defender, SmartScreen or Gatekeeper to run SHIKARI; a verified
release binary that an antivirus flags is a false positive to report (to the
vendor and to us), not a protection to switch off.

## Supported versions

Only the latest release is supported with security fixes. There is one
release line; please upgrade rather than asking for a backport.
