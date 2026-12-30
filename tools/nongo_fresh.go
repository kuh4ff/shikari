package tools

// Fresh-user (no sudo, no Go) fixes for the non-go install lanes,
// from all-tools-nongo-audit.md (24 Dec 2026):
//
//   - pip: python3 is present on a fresh Debian/Ubuntu but the pip
//     module often is not. ensurePip bootstraps it root-free
//     (ensurepip --user, then a per-user venv) and only then fails
//     with a named, honest error. SHIKARI never runs sudo.
//   - git / npm: a missing git or node/npm prerequisite is a named
//     error up front, not a clone/npm failure tail. A git that
//     SHIKARI itself installed (bundled/apt launcher) counts.
//   - apt: the Kali-source subset is named-blocked when it is not
//     in the configured sources and recovery would need root
//     (writing /etc/apt or /var/lib/apt/lists). SHIKARI never runs
//     sudo and never writes system apt state as a normal user.
//   - github-release: checksum-asset naming covers jq's
//     sha256sum.txt (and friends), and catalog entries may pin an
//     exact release tag instead of floating on /releases/latest.

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// ----------------------------------------------------------------
// pip bootstrap (ensurepip, no sudo)
// ----------------------------------------------------------------

// pipProbe reports whether `argv -m pip` actually runs.
func pipProbe(ctx context.Context, argv []string) bool {
	args := append(append([]string{}, argv[1:]...), "-m", "pip", "--version")
	_, err := runCmd(ctx, "", nil, argv[0], args...)
	return err == nil
}

// ensurePip returns a python argv whose `-m pip` works, bootstrapping
// pip root-free when the interpreter has none:
//
//  1. probe `python -m pip --version` (the common case: done);
//  2. `python -m ensurepip --upgrade --user` (per-user site, no
//     sudo, no system writes), then probe again;
//  3. `python -m ensurepip --upgrade` (a user-writable python.org /
//     venv-style install where --user is disabled), probe again;
//  4. a private venv under the bundled dir
//     (`python -m venv <bundled>/.pip-venv`) whose interpreter is
//     returned for the pip install only — launchers keep using the
//     system python3 with pylibs on PYTHONPATH;
//  5. otherwise a named error: Debian/Ubuntu system python disables
//     ensurepip and ships pip/venv as separate admin packages, and
//     SHIKARI never runs sudo to get them.
//
// The returned note names the bootstrap route when one was needed.
func ensurePip(ctx context.Context, argv []string) (pipArgv []string, note string, err error) {
	if len(argv) == 0 {
		return nil, "", fmt.Errorf("pip bootstrap: no python interpreter")
	}
	if pipProbe(ctx, argv) {
		return argv, "", nil
	}
	var tried []string
	for _, extra := range [][]string{{"--upgrade", "--user"}, {"--upgrade"}} {
		args := append(append([]string{}, argv[1:]...), "-m", "ensurepip")
		args = append(args, extra...)
		out, rerr := runCmd(ctx, "", nil, argv[0], args...)
		label := strings.Join(argv, " ") + " -m ensurepip " + strings.Join(extra, " ")
		if rerr != nil {
			tried = append(tried, label+": "+tailString(strings.TrimSpace(string(out)), 300))
			continue
		}
		if pipProbe(ctx, argv) {
			return argv, "pip bootstrapped root-free via `" + label + "` (no sudo)", nil
		}
		tried = append(tried, label+": ran but `-m pip` still does not work")
	}
	// Venv fallback: venv creation runs ensurepip inside the venv,
	// so it can succeed where the system site is locked down, and
	// everything lands under the bundled dir (per-user, no sudo).
	venvDir := filepath.Join(BundledDir(), ".pip-venv")
	venvPython := filepath.Join(venvDir, "bin", "python")
	if runtime.GOOS == "windows" {
		venvPython = filepath.Join(venvDir, "Scripts", "python.exe")
	}
	for attempt := 0; attempt < 2; attempt++ {
		if _, serr := os.Stat(venvPython); serr != nil {
			args := append(append([]string{}, argv[1:]...), "-m", "venv", venvDir)
			out, rerr := runCmd(ctx, "", nil, argv[0], args...)
			if rerr != nil {
				tried = append(tried, strings.Join(argv, " ")+" -m venv: "+tailString(strings.TrimSpace(string(out)), 300))
				break
			}
		}
		if _, serr := os.Stat(venvPython); serr == nil && pipProbe(ctx, []string{venvPython}) {
			return []string{venvPython}, "pip bootstrapped root-free via a private venv at " + venvDir + " (no sudo)", nil
		}
		// A half-created venv from an interrupted bootstrap must
		// not poison every later install: drop OUR venv dir and
		// recreate once.
		_ = os.RemoveAll(venvDir)
	}
	return nil, "", fmt.Errorf("pip module missing for %s and root-free bootstrap failed (tried: %s) — Debian/Ubuntu system python disables ensurepip and ships pip/venv as separate packages: an admin must install python3-pip (or python3-venv), or use a per-user Python from python.org; SHIKARI never runs sudo", strings.Join(argv, " "), strings.Join(tried, "; "))
}

// ----------------------------------------------------------------
// Named prerequisites: git, node/npm
// ----------------------------------------------------------------

// gitBinary resolves a usable git: SHIKARI's own bundled/apt
// launcher first (Resolve), then PATH. A fresh user whose only git
// is the one `shikari tools install git` extracted must still be
// able to install the git-method tools.
func gitBinary() (string, bool) {
	if p, _, ok := Resolve("git"); ok {
		return p, true
	}
	if p, err := exec.LookPath("git"); err == nil {
		return p, true
	}
	return "", false
}

// requireGit is the named prerequisite error for git-method tools
// (and pip git+https packages like ghauri): the clone must never
// be the thing that discovers git is missing.
func requireGit(tool string) (string, error) {
	if p, ok := gitBinary(); ok {
		return p, nil
	}
	return "", fmt.Errorf("install %s: BLOCKED (named prerequisite): git binary not found (checked SHIKARI bundled dir and PATH) — %s installs by pinned-commit git clone; install git with your OS package manager (admin) or put a portable git on PATH, then retry; SHIKARI never runs sudo", tool, tool)
}

// requireNodeNpm is the named prerequisite error for npm-method
// tools (retire): node and npm are named separately, because a
// fresh Linux normally has neither and the old failure was a bare
// npm exec error tail.
func requireNodeNpm(tool, pkg string) (node, npm string, err error) {
	node, nerr := exec.LookPath("node")
	npm, merr := exec.LookPath("npm")
	if nerr == nil && merr == nil {
		return node, npm, nil
	}
	var missing []string
	if nerr != nil {
		missing = append(missing, "node")
	}
	if merr != nil {
		missing = append(missing, "npm")
	}
	return "", "", fmt.Errorf("install %s: BLOCKED (named prerequisite): %s not found on PATH — %s is the pinned npm package %s and needs Node.js + npm preinstalled; SHIKARI normally fetches the pinned per-user Node.js tarball itself (no sudo; disable with SHIKARI_DISABLE_NODE_TARBALL=1), or install Node.js LTS from https://nodejs.org/ or via your OS package manager (admin), reopen the terminal, then retry; SHIKARI never runs sudo and never bundles node in its installer", tool, strings.Join(missing, " and "), tool, pkg)
}

// ----------------------------------------------------------------
// apt: Kali-source subset named-blocked (never sudo)
// ----------------------------------------------------------------

// kaliSourceAptPackages is the apt subset whose packages come from
// the Kali source, not Ubuntu/Debian mainstream (audit 24 Dec 2026:
// the repo's Kali list intersected with the catalog, plus
// cloud-enum; hashcat is excluded — it is in Ubuntu universe and
// stays a normal COND apt install). On a Kali machine, or where an
// admin already configured the Kali source, these download fine
// root-free and are NOT blocked; the block fires only when the
// package is absent from the configured sources and the only
// recovery (adding a source, apt-get update) needs root.
var kaliSourceAptPackages = map[string]bool{
	"wpscan": true, "joomscan": true, "theharvester": true,
	"metasploit-framework": true, "exploitdb": true, "ghidra": true,
	"jadx": true, "zaproxy": true, "burpsuite": true, "sslyze": true,
	"commix": true, "xsser": true, "lbd": true, "urlcrazy": true,
	"massdns": true, "cloud-enum": true,
	// john/nikto: Ubuntu stock builds fail the capability
	// probe (john without jumbo formats, nikto 2.1.5 without
	// json -Format); Kali builds are the ones the seeded
	// argv needs (tools152 run3 verify-fail both).
	"john": true, "nikto": true,
}

// IsKaliSourceAptPackage reports whether pkg is in the named
// Kali-source apt subset. Exported for status/doctor wording.
func IsKaliSourceAptPackage(pkg string) bool { return kaliSourceAptPackages[pkg] }

// aptEuid is the effective uid seam (tests stub a non-root user on
// a root test VM). Windows has no apt lane; Geteuid returns -1.
var aptEuid = os.Geteuid

// aptRecoveryNeedsRoot reports whether apt source recovery
// (restore /etc/apt files + apt-get update into /var/lib/apt/lists)
// would need root this process does not have.
func aptRecoveryNeedsRoot() bool {
	return runtime.GOOS != "windows" && aptEuid() != 0
}

// aptSourceBlockedError is the honest named-blocked error for an
// apt package that is not in the configured sources when recovery
// needs root. It never suggests SHIKARI will sudo, because it
// will not.
func aptSourceBlockedError(pkg string, cause error) error {
	if kaliSourceAptPackages[pkg] {
		return fmt.Errorf("apt download %s: BLOCKED (named): %s is a Kali-source package and is not in your configured apt sources — the home-dir apt route is disabled (SHIKARI_DISABLE_KALI_HOME_APT=1) or unavailable here, and adding the Kali source system-wide needs admin/root; SHIKARI never runs sudo or writes /etc/apt or /var/lib/apt/lists; unset SHIKARI_DISABLE_KALI_HOME_APT to use the home-dir apt state, run SHIKARI on Kali, or install %s yourself with your package manager — a working system binary is then counted as installed (cause: %v)", pkg, pkg, pkg, cause)
	}
	return fmt.Errorf("apt download %s: BLOCKED (named): package not in your configured apt sources (or apt lists are stale/empty) — refreshing lists (apt-get update) needs admin/root, and SHIKARI never runs sudo; have an admin run `apt update` (and enable the universe component on Ubuntu), or install %s yourself with your package manager — a working system binary is then counted as installed (cause: %v)", pkg, pkg, cause)
}

// aptMissingToolError names a missing apt system tool (non-Debian
// distro) instead of a bare exec lookup failure.
func aptMissingToolError(pkg string, cause error) error {
	return fmt.Errorf("apt download %s: BLOCKED (named): the apt lane needs a Debian-family system (apt-get/apt-cache/dpkg-deb) and it is not available here — SHIKARI never runs sudo and cannot install apt itself; install %s with your distro package manager (a working system binary is then counted as installed) or use a Debian/Ubuntu/Kali machine or WSL distro (cause: %v)", pkg, pkg, cause)
}

// ----------------------------------------------------------------
// github-release: checksum asset naming + version pin
// ----------------------------------------------------------------

// isChecksumsAssetName reports whether a release asset name is a
// checksums file. Covers goreleaser checksums.txt, jq's
// sha256sum.txt, SHA256SUMS, per-asset <asset>.sha256 sidecars and
// *.sha256sum; signatures/attestations (.sig, .asc, .json such as
// trivy's checksums.txt.sigstore.json) are never checksums.
func isChecksumsAssetName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, bad := range []string{".sig", ".asc", ".json", ".pem", ".crt", ".sigstore"} {
		if strings.HasSuffix(n, bad) {
			return false
		}
	}
	base := n
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		base = base[i+1:]
	}
	switch base {
	case "sha256sum.txt", "sha256sums.txt", "sha256sum", "sha256sums",
		"checksums.txt", "checksums", "checksum.txt":
		return true
	}
	// NEXT38 naming sach: pehle "sha256-notes.txt" ya
	// "mychecksums-backup.txt" bhi checksums file ban
	// jata tha aur release order me pehle aakar asal
	// checksums.txt ko hara deta tha -- phir entry na
	// milne par install unverified ho jata tha. Ab
	// sirf known shape: <something>_checksums.txt /
	// <something>-checksums.txt (goreleaser project
	// prefix) ya sha256sum(s) naam. Per-asset sidecar
	// waisa hi.
	if strings.HasSuffix(base, "_checksums.txt") ||
		strings.HasSuffix(base, "-checksums.txt") ||
		strings.HasSuffix(base, "_checksum.txt") ||
		strings.HasSuffix(base, "-checksum.txt") {
		return true
	}
	if strings.HasSuffix(n, ".sha256") || strings.HasSuffix(n, ".sha256sum") {
		return true
	}
	return false
}

// findChecksumsAssetFor picks the checksums asset for one release
// asset: an exact <asset>.sha256 sidecar wins over a generic
// checksums file.
func findChecksumsAssetFor(assets []githubAsset, assetName string) *githubAsset {
	for i := range assets {
		if strings.EqualFold(assets[i].Name, assetName+".sha256") {
			return &assets[i]
		}
	}
	return findChecksumsAsset(assets)
}

// checksumForAsset looks assetName up in a parsed checksums map,
// tolerating ./ prefixes and a hash-only sidecar file (key "").
func checksumForAsset(sums map[string]string, assetName string) (string, bool) {
	if v, ok := sums[assetName]; ok {
		return v, true
	}
	if v, ok := sums["./"+assetName]; ok {
		return v, true
	}
	for k, v := range sums {
		if strings.EqualFold(strings.TrimPrefix(k, "./"), assetName) {
			return v, true
		}
	}
	if v, ok := sums[""]; ok && len(sums) == 1 {
		return v, true
	}
	return "", false
}

// releaseAPIURL is the GitHub API URL for a repo release: the
// pinned tag when the catalog pins one, else latest. Pinning is
// the norm for catalog entries; latest remains only as the
// fallback for hand-written/custom catalog entries.
func releaseAPIURL(repo, pinnedTag string) string {
	if strings.TrimSpace(pinnedTag) != "" {
		return "https://api.github.com/repos/" + repo + "/releases/tags/" + url.PathEscape(strings.TrimSpace(pinnedTag))
	}
	return "https://api.github.com/repos/" + repo + "/releases/latest"
}
