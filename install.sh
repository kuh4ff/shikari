#!/bin/sh
# SHIKARI installer for Linux - per-user, no sudo.
# Downloads the release archive + checksums.txt, verifies SHA-256
# BEFORE extracting, installs to ~/.local/bin/shikari.
# Env overrides (for mirrors/tests): SHIKARI_VERSION, SHIKARI_RELEASE_BASE
#   SHIKARI_RELEASE_BASE=https://github.com/kuh4ff/shikari/releases/download
set -eu
VERSION="${SHIKARI_VERSION:-latest}"
BASE="${SHIKARI_RELEASE_BASE:-https://github.com/kuh4ff/shikari/releases/download}"
BIN_DIR="${SHIKARI_BIN_DIR:-$HOME/.local/bin}"
if [ "${1:-}" = "--uninstall" ]; then
  rm -f "$BIN_DIR/shikari"; echo "removed $BIN_DIR/shikari (config/data kept)"; exit 0
fi
os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$os" in linux) ;; *) echo "unsupported OS: $os (Windows: use install.ps1)" >&2; exit 1;; esac
arch=$(uname -m)
case "$arch" in x86_64|amd64) arch=amd64;; aarch64|arm64) arch=arm64;; *) echo "unsupported arch: $arch" >&2; exit 1;; esac
if [ "$VERSION" = latest ]; then
  # Resolve latest tag via redirect; fail loudly if the repo is not published yet.
  VERSION=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$BASE/../latest" | sed 's|.*/v||')
  [ -n "$VERSION" ] || { echo "could not resolve latest version" >&2; exit 1; }
fi
archive="shikari_${VERSION}_${os}_${arch}.tar.gz"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
echo "downloading $archive (v$VERSION)"
curl -fsSL -o "$tmp/$archive" "$BASE/v$VERSION/$archive"
curl -fsSL -o "$tmp/checksums.txt" "$BASE/v$VERSION/checksums.txt"
(cd "$tmp" && grep " $archive\$" checksums.txt | sha256sum -c -) || {
  echo "CHECKSUM MISMATCH - refusing to install" >&2; exit 1; }
tar -xzf "$tmp/$archive" -C "$tmp"
mkdir -p "$BIN_DIR"
install -m 0755 "$tmp/shikari" "$BIN_DIR/shikari"
echo "installed: $BIN_DIR/shikari"
"$BIN_DIR/shikari" version || true
case ":$PATH:" in *":$BIN_DIR:"*) ;; *)
  echo "NOTE: $BIN_DIR is not on PATH. Add to your shell profile:"
  echo "  export PATH=\"$BIN_DIR:\$PATH\"";; esac
echo "next: shikari   (first run asks before downloading any tools)"
echo "core tools (prebuilt, no Go needed): shikari tools install subfinder httpx katana nuclei ffuf interactsh-client"
