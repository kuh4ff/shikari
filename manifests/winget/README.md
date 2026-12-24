# winget manifest (prepared, not submitted)

Submission is the owner's click: a pull request to `microsoft/winget-pkgs`
adding these three files under
`manifests/o/OWNER/Shikari/<version>/` (first letter of the publisher id,
lowercase), after the GitHub release with the real archive + SHA-256 exists.
winget validates the manifest, downloads the archive from the vendor URL,
checks the hash, and runs a sandboxed install test.

Before submitting, replace every `OWNER`, the version, the URLs and the
`InstallerSha256` values with the real release values, then validate locally:

```powershell
winget validate --manifest .\manifests\winget
winget install --manifest .\manifests\winget --scope user
```

The package uses the portable-zip type with `--scope user`, so it installs
per-user with no admin and exposes `shikari` on PATH. Update the manifests
per release (version + URLs + hashes); a stale hash fails validation, which
is the point.
