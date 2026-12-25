# Installing SHIKARI

SHIKARI ships as a single binary from
[GitHub Releases](https://github.com/kuh4ff/shikari/releases) — that is the
primary and supported install route. Every install is **per-user**: no
`sudo`, no administrator rights, and the archive's SHA-256 is verified
against the release `checksums.txt` **before** anything is extracted.

Supported platforms:

| OS | Architectures | Notes |
|---|---|---|
| Linux | amd64, arm64 | Full catalog support (see [tools.md](tools.md)) |
| macOS | arm64 (Apple Silicon) | No Intel (darwin/amd64) build — named error, not a silent failure |
| Windows | amd64 | Native binary; 47 linux-only catalog tools need WSL (named per tool) |

## Linux

```bash
curl -fsSL https://github.com/kuh4ff/shikari/releases/latest/download/install.sh | sh
shikari version
shikari
```

The installer detects OS/architecture, downloads the matching archive plus
`checksums.txt`, verifies the checksum, and installs to
`~/.local/bin/shikari`. If `~/.local/bin` is not on your `PATH`, it prints
the exact line to add to your shell profile:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

Pin a specific version instead of latest:

```bash
SHIKARI_VERSION=0.162.11 sh -c 'curl -fsSL https://github.com/kuh4ff/shikari/releases/latest/download/install.sh | sh'
```

Uninstall (config and data are kept):

```bash
curl -fsSL https://github.com/kuh4ff/shikari/releases/latest/download/install.sh | sh -s -- --uninstall
```

## macOS (Apple Silicon)

Same one command as Linux:

```bash
curl -fsSL https://github.com/kuh4ff/shikari/releases/latest/download/install.sh | sh
shikari version
```

Installs per-user to `~/.local/bin/shikari`, checksum-verified. Intel Macs
are not supported by a native build; use the Linux build inside a VM/WSL-
equivalent, or build from source (below).

## Windows

PowerShell:

```powershell
irm https://github.com/kuh4ff/shikari/releases/latest/download/install.ps1 | iex
shikari version
shikari
```

Windows amd64 archive, SHA-256 verified before install, per-user — no
administrator rights. The binary itself runs natively; of the 152 catalog
tools, 47 are linux-only and need
[WSL](https://learn.microsoft.com/windows/wsl/install) on Windows.
SHIKARI names those tools per tool instead of pretending they ran.

## Manual download

Every platform archive plus `checksums.txt` is on the
[releases page](https://github.com/kuh4ff/shikari/releases):
`linux_amd64`, `linux_arm64`, `darwin_arm64`, `windows_amd64`.
Verify before running:

```bash
sha256sum -c checksums.txt   # Linux/macOS (shasum -a 256 -c also works)
```

```powershell
Get-FileHash .\shikari_<version>_windows_amd64.zip -Algorithm SHA256
# compare with the matching line in checksums.txt
```

Each archive contains only the binary plus `LICENSE`, `DISCLOSURE` and
`NOTICE.md` — no payload lists, no third-party tools bundled. Those are
fetched later, on your explicit consent, from their upstream projects
([tools.md](tools.md), [payloads.md](payloads.md)).

## Build from source

Requires Go:

```bash
git clone https://github.com/kuh4ff/shikari.git
cd shikari
go build -trimpath -ldflags "-s -w" -o shikari .
./shikari version
```

## First run

```bash
shikari doctor
```

`doctor` reports readiness (scope, tools, keys, AI, CA, OAST, update
status) with a fix line for every warning. Then declare scope and hunt:
[getting-started.md](getting-started.md) and [first-hunt.md](first-hunt.md).

## Updating

Once installed, `shikari update` checks GitHub Releases and, with your
consent, downloads, checksum-verifies and atomically replaces the binary,
keeping a rollback copy. See [update.md](update.md). Very old builds
(before the update feature existed) need one reinstall with the install
script above; after that, `shikari update` handles it.

## Install problems?

Checksum mismatch, `shikari: command not found`, unsupported architecture,
proxy/offline errors: [troubleshooting.md](troubleshooting.md).
