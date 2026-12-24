# Homebrew formula (prepared, not published)

Publishing is the owner's click: create a tap repository named
`OWNER/homebrew-tap` and commit `shikari.rb` to its `Formula/` folder.
Users then run:

```sh
brew install OWNER/tap/shikari
```

GoReleaser (see `../.goreleaser.yaml`) can push an updated formula to the
tap on every release once the tap exists and a token is configured; until
then, bump version, URLs and sha256 values by hand per release from
`checksums.txt`. The formula installs the prebuilt binary (no Go toolchain
needed by users) and its `test` block runs `shikari version`.

Before publishing, replace every `OWNER`, the version, the URLs, the
sha256 values and the license placeholder with real values.
