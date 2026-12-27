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
# NEXT32: fail fast on an unresolvable/garbage version. Before,
# a failed latest-resolve still continued: the pipeline exit was
# sed's (0), curl's failure was swallowed, and VERSION became a
# garbage URL fragment that built a garbage download URL.
valid_version() {
  case "$1" in
    ''|*[!0-9.]*) return 1 ;;
  esac
  # strict X.Y.Z (numeric parts, exactly two dots)
  awk -v v="$1" 'BEGIN { n=split(v,a,"."); if (n!=3) exit 1; for (i=1;i<=3;i++) if (a[i]=="" || a[i] ~ /[^0-9]/) exit 1 }'
}
VERSION=$(printf '%s' "$VERSION" | sed 's/^v//')
if [ "$VERSION" = latest ]; then
  # Resolve latest tag via redirect; any curl failure is fatal
  # and named - never construct a URL from an unvalidated value.
  if ! effective=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$BASE/../latest"); then
    echo "error: could not resolve latest SHIKARI version from $BASE/../latest (network/proxy? check HTTPS_PROXY/ALL_PROXY and CA bundle env, or pin SHIKARI_VERSION=X.Y.Z)" >&2
    exit 1
  fi
  VERSION=$(printf '%s' "$effective" | sed -n 's|.*/v\([0-9][0-9.]*\)$|\1|p')
  if ! valid_version "$VERSION"; then
    echo "error: latest-version resolve returned an unexpected redirect (no vX.Y.Z tag at the end) - refusing to build a download URL from it; pin SHIKARI_VERSION=X.Y.Z to bypass" >&2
    exit 1
  fi
elif ! valid_version "$VERSION"; then
  echo "error: SHIKARI_VERSION must be X.Y.Z or latest (got an invalid version string) - refusing to build a download URL from it" >&2
  exit 1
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
