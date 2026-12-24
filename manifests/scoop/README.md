# Scoop manifest (prepared, not published)

Publishing is the owner's click: create a bucket repository (for example
`OWNER/scoop-bucket`) and commit `shikari.json` to its `bucket/` folder.
Users then run:

```powershell
scoop bucket add shikari https://github.com/OWNER/scoop-bucket
scoop install shikari
```

Scoop drops a shim in `~/scoop/shims` (already on PATH) pointing at the
versioned app directory, so updates swap the target and PATH never changes.
The manifest's `checkver`/`autoupdate` blocks let Scoop's tooling bump the
version, URL and hash from each new GitHub release and its `checksums.txt`.

Before publishing, replace every `OWNER`, the version, the URLs and the
hashes with real release values.
