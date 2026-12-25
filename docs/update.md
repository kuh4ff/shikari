# Updating SHIKARI

SHIKARI updates itself from
[GitHub Releases](https://github.com/kuh4ff/shikari/releases) — the same
place it installs from. Nothing downloads without your consent, and an
unverified binary is never installed.

## Commands

```bash
shikari update --check   # check only: notice, no download
shikari update           # check, then ask [y/N] before downloading
shikari update --yes     # check and apply (for scripts)
```

Exit codes for `--check`: `0` up to date, `2` update available,
`1` check failed (for example offline — named, never silent, because you
asked explicitly).

## What an update does

1. Queries the latest release of `kuh4ff/shikari` on GitHub.
2. If you are current, says so and stops.
3. If a newer version exists, shows `current -> latest` and asks for
   consent (interactive prompt, or `--yes`). In a non-interactive shell
   without `--yes`, it refuses by name rather than guessing.
4. Downloads your platform archive plus `checksums.txt` and verifies the
   SHA-256 **before** extracting. Checksum mismatch — or a missing
   `checksums.txt`/entry — is a refusal; your current binary is untouched.
5. Runs the staged binary's `version` to prove it is the expected build.
6. Replaces the binary atomically (same-directory rename; on Windows the
   running `.exe` is renamed aside first, since Windows will not
   overwrite a running executable). A rollback copy, `shikari.bak-prev`,
   is always kept. If the binary is a symlink, its target is updated and
   that is named in the output.
7. Your config, scope, keys, sessions and run data are never touched.
   The currently running process keeps the old version; the next run is
   the new one — the output says so.

## Update notices

Bare `shikari` and `shikari doctor` can show a cached "update available"
notice. The last check is cached in your user cache directory
(`~/.cache/shikari/update-check.json` on Linux) with a 24-hour TTL, so
starting SHIKARI does not hit the network every time. Offline, the notice
path stays silent (doctor shows a named WARN with the fix command, never
a FAIL for being offline).

Opt out of passive notices entirely:

```bash
export SHIKARI_NO_UPDATE_CHECK=1
```

An explicit `shikari update` still works with that set — opting out of
notices is not opting out of updates you ask for.

## One-time note for very old builds

Self-update exists in current releases. Builds from **before** the update
feature cannot update themselves — there is no code in them to do it.
If `shikari update` is unknown or says there is no remote update server,
reinstall once with the install script ([install.md](install.md));
every update after that is `shikari update`.

## Platform notes

- **Intel Mac (darwin/amd64):** no release asset is built, so update
  reports that by name with the available asset list instead of failing
  obscurely. Apple Silicon (arm64) is supported.
- **Windows:** the rename-aside path is covered by tests; if an update
  ever leaves a `shikari.exe.old-<timestamp>` file behind, it is safe to
  delete once the new version runs.
- **Mirrors:** `SHIKARI_UPDATE_API_URL` overrides the release API endpoint
  for mirrors/tests. Asset URLs must be HTTPS (plain HTTP only for
  localhost), and the default endpoint pins downloads to `github.com`.

## Rollback

The previous binary is kept next to the new one as `shikari.bak-prev`.
To roll back, replace the binary with that copy (on Windows, rename the
current `.exe` aside first). Please also file an issue describing what
broke — version, OS, exact command, expected vs actual.
