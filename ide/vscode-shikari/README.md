# SHIKARI — VS Code Extension (v0.2.0)

Thin wrapper around the `shikari` CLI. It spawns the binary in the
open workspace folder and streams output to the **SHIKARI** output
channel. It never embeds secrets and never passes an API key.

## Install (development / manual)

```sh
# From this directory, package it (needs @vscode/vsce, see below):
npx -y @vscode/vsce package
# then install the .vsix:
code --install-extension shikari-0.2.0.vsix
```

Or copy the folder (without node_modules) to your extensions dir:
`~/.vscode/extensions/shikari-0.2.0/` (Linux) or
`%USERPROFILE%\.vscode\extensions\shikari-0.2.0\` (Windows), then
reload VS Code.

## Requirements

- The `shikari` binary on PATH (or set `shikari.binaryPath`, e.g.
  `D:\tools\shikari\shikari.exe` on Windows).
- Open folder = a scan directory with `config/scope.yaml`
  (own website only). Run `shikari init --target kuashal.tech`
  once if you have none.

## Commands (Command Palette)

| Command | What it runs |
|---|---|
| `SHIKARI: Run Discover` | `shikari discover` |
| `SHIKARI: Run Hunt (safe)` | `shikari hunt --modules a01,a05,h02,h16_clientside,pack-live,pack-inventory,ai-pack,bugclasses --safe` |
| `SHIKARI: Show Report` | `shikari report`, then opens `reports/report.md` |
| `SHIKARI: Start Dashboard` | `shikari serve --addr 127.0.0.1:8765 --dir .` in a terminal |
| `SHIKARI: Open Dashboard (webview)` | Starts `shikari serve` if not already running (checked via `http://127.0.0.1:8765/api/status`), then opens the dashboard in a VS Code webview panel |
| `SHIKARI: Auto Run (targets file)` | File picker (`.txt` / `.json` / `.md`), then `shikari auto --targets <file> --safe` |

Hunt and auto are always `--safe` (hardcoded). The dashboard binds
127.0.0.1 only. Scans from the dashboard enforce `scope.yaml`
and refuse `destructive_tests: true`.

### Webview dashboard

`SHIKARI: Open Dashboard (webview)` does not duplicate the
dashboard HTML: it opens a panel titled **SHIKARI Dashboard** whose
only content is an `<iframe>` pointing at the page served by
`shikari serve` (`http://127.0.0.1:<port>/`). The panel's CSP allows
`frame-src http://127.0.0.1:*` and nothing else remote. If the
server cannot be started, the command shows an error instead of a
blank panel. Re-running the command reveals the existing panel.

### Auto run

Pick a targets file (`.txt`: one host/URL per line; `.json`: array
or `{"targets": [...]}`; `.md`: list items / bare host lines) and
the extension runs the full pipeline for every target in it
(`init scope -> discover --deep -> matrix -> hunt --safe ->
validate -> report -> ai --plan`). Cancelling the picker does
nothing. Progress streams live to the **SHIKARI** output channel.

## Settings

- `shikari.binaryPath` (default `"shikari"`) — path to the binary.
  Set it in Settings (`Ctrl+,` → search `shikari.binaryPath`) or in
  `.vscode/settings.json`:
  ```json
  { "shikari.binaryPath": "D:\\tools\\shikari\\shikari.exe" }
  ```
- `shikari.dashboardPort` (default `8765`)

## Status

Verified in the VM: `package.json` parses, `extension.js` passes
`node --check`, commands registered, `.vsix` packaged with
`npx -y @vscode/vsce package`. Real install in VS Code is the
user's step — no VS Code in this VM, so it was not installed or
tested inside VS Code.
