package tools

// Home-dir apt state for the Kali-source subset (lane KALI,
// 24 Dec 2026): the 15 Kali apt tools (wpscan, joomscan,
// theharvester, metasploit, exploitdb, ghidra, jadx, zaproxy,
// burpsuite, sslyze, commix, xsser, lbd, urlcrazy, massdns —
// plus cloud-enum from the same audited subset) are not in the
// Ubuntu sources, and adding the Kali source system-wide needs
// root. SHIKARI never runs sudo, so instead apt itself is
// pointed at a per-user state dir inside the home dir:
//
//   - Dir::Etc::sourceparts = <state>/sources.list.d holding a
//     copy of the user's configured system sources PLUS one
//     kali-rolling line signed-by the Kali archive keyring
//     embedded in this binary (SHA-256 pinned below and checked
//     before every use — the same keyring recorded in
//     tools/apt-sources.json);
//   - Dir::Etc::preferences = <state>/preferences pinning every
//     kali-rolling package to priority 100, so a package that
//     exists in the system sources (libc6, python3, ruby, …)
//     still resolves to the SYSTEM version and only genuinely
//     Kali-only packages come from Kali. Without the pin the
//     extracted prefix would fill with Kali-rolling libc/glibc
//     that may not run on the host;
//   - Dir::State::lists / Dir::Cache under <state>, so
//     `apt-get update` and `apt-get download` write only inside
//     the home dir;
//   - APT::Sandbox::User = the current user (apt's default _apt
//     sandbox user cannot write a home dir it does not own).
//
// Nothing under /etc/apt or /var/lib/apt is read for writing or
// modified; the system sources are only copied FROM. The .debs
// then land in the same persistent .apt-cache and extract into
// the same .apt-root as every other apt tool (plan/71), so
// repair/manifest handling is unchanged. A partial `apt-get
// update` failure (one mirror down) is tolerated when the
// target package still has a candidate afterwards; otherwise
// the failure is named, never faked.
//
// Opt out with SHIKARI_DISABLE_KALI_HOME_APT=1 (the old
// named-blocked error then applies).

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Kali archive keyring, embedded so an installed binary (no
// repo checkout) carries it. Public key only; the SHA-256 is
// the one recorded in tools/apt-sources.json (generated from
// the live system 23 Nov 2026) and is verified before use.
//
//go:embed apt-sources/kali-archive-keyring.gpg
var kaliArchiveKeyring []byte

const kaliArchiveKeyringSHA256 = "d7f0a918930496f1f91e209d244a68b878a2ab6ace859d3f8b5ebfce60ac85fa"

const kaliRollingSourceLine = "deb [signed-by=%s] https://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware\n"

// KaliAptStateEnv overrides the home-dir apt state dir (tests).
const KaliAptStateEnv = "SHIKARI_TOOLS_KALI_APT_STATE"

// KaliAptStateDir is the per-user apt state for the Kali lane:
// <repo-or-install-root>/.apt-state-kali (next to .apt-root /
// .apt-cache, dot-prefixed for the same go-tool reason).
func KaliAptStateDir() string {
	if d := os.Getenv(KaliAptStateEnv); d != "" {
		return d
	}
	return filepath.Join(filepath.Dir(BundledDir()), ".apt-state-kali")
}

// kaliHomeAptEnabled reports whether the home-dir apt route may
// run: Linux only (the Kali subset is linux/amd64 in the
// catalog) and not opted out.
func kaliHomeAptEnabled() bool {
	return runtime.GOOS == "linux" && os.Getenv("SHIKARI_DISABLE_KALI_HOME_APT") != "1"
}

// kaliHomeAptOpts are the -o options that confine apt to the
// home-dir state. Lists/cache/sources/preferences all live
// under state; translations and dep11 indexes are off (they
// tripled the lists size in the 24 Dec probe for zero download
// benefit).
func kaliHomeAptOpts(state string) []string {
	sandboxUser := ""
	if u, err := user.Current(); err == nil && u.Username != "" {
		sandboxUser = u.Username
	} else if v := os.Getenv("USER"); v != "" {
		sandboxUser = v
	}
	// Empty value = no sandbox drop; apt then downloads as the
	// invoking user, which is exactly who owns the state dir.
	return []string{
		"-o", "Dir::Etc::sourcelist=/dev/null",
		"-o", "Dir::Etc::sourceparts=" + filepath.Join(state, "sources.list.d"),
		"-o", "Dir::Etc::preferences=" + filepath.Join(state, "preferences"),
		"-o", "Dir::Etc::preferencesparts=/dev/null",
		"-o", "Dir::State::lists=" + filepath.Join(state, "lists"),
		"-o", "Dir::Cache=" + filepath.Join(state, "cache"),
		"-o", "APT::Sandbox::User=" + sandboxUser,
		"-o", "Acquire::Languages=none",
		// Keep indexes gzipped on disk: uncompressed Ubuntu+Kali
		// lists measured 269 MB in the fresh proof.
		"-o", "Acquire::GzipIndexes=true",
		"-o", "Acquire::IndexTargets::deb::DEP-11::DefaultEnabled=false",
		"-o", "Acquire::IndexTargets::deb::DEP-11-icons::DefaultEnabled=false",
		"-o", "Acquire::IndexTargets::deb::CNF::DefaultEnabled=false",
	}
}

// setupKaliHomeAptState creates/refreshes the state dir and
// returns it. System sources are re-copied every time (cheap,
// and a distro upgrade changes them); a system source that
// already mentions Kali is skipped so the embedded-keyring
// line is the only Kali entry. The keyring is written from the
// embedded copy only after its SHA-256 matches the pin.
func setupKaliHomeAptState() (string, error) {
	sum := sha256.Sum256(kaliArchiveKeyring)
	if hex.EncodeToString(sum[:]) != kaliArchiveKeyringSHA256 {
		return "", fmt.Errorf("embedded Kali archive keyring SHA-256 %s does not match the pinned %s — refusing to trust it", hex.EncodeToString(sum[:]), kaliArchiveKeyringSHA256)
	}
	state := KaliAptStateDir()
	for _, sub := range []string{"lists/partial", "cache/archives/partial", "sources.list.d"} {
		if err := os.MkdirAll(filepath.Join(state, sub), 0o755); err != nil {
			return "", fmt.Errorf("kali home apt state: cannot create %s: %w", filepath.Join(state, sub), err)
		}
	}
	keyringPath := filepath.Join(state, "kali-archive-keyring.gpg")
	if err := os.WriteFile(keyringPath, kaliArchiveKeyring, 0o644); err != nil {
		return "", fmt.Errorf("kali home apt state: cannot write keyring: %w", err)
	}
	kaliList := fmt.Sprintf(kaliRollingSourceLine, keyringPath)
	if err := os.WriteFile(filepath.Join(state, "sources.list.d", "shikari-kali.list"), []byte(kaliList), 0o644); err != nil {
		return "", fmt.Errorf("kali home apt state: cannot write kali source: %w", err)
	}
	// Pin Kali below every system source: system versions win
	// wherever they exist (libc, interpreters), Kali supplies
	// only what the system sources do not have.
	prefs := "Package: *\nPin: release a=kali-rolling\nPin-Priority: 100\n"
	if err := os.WriteFile(filepath.Join(state, "preferences"), []byte(prefs), 0o644); err != nil {
		return "", fmt.Errorf("kali home apt state: cannot write preferences: %w", err)
	}
	copySystemAptSources(filepath.Join(state, "sources.list.d"))
	return state, nil
}

// copySystemAptSources copies the configured system sources
// (read-only) into the home state so dependency candidates
// prefer system versions under the Kali pin. Best-effort: a
// system with no readable sources still gets the Kali line
// alone. Files mentioning Kali are skipped (the shikari-kali
// line replaces them, with the embedded keyring).
func copySystemAptSources(destDir string) {
	// Drop stale copies from a previous setup first.
	if ents, err := os.ReadDir(destDir); err == nil {
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), "shikari-system-") {
				_ = os.Remove(filepath.Join(destDir, e.Name()))
			}
		}
	}
	copyOne := func(src, destName string) {
		data, err := os.ReadFile(src)
		if err != nil || len(data) == 0 {
			return
		}
		if strings.Contains(strings.ToLower(string(data)), "kali") {
			return
		}
		_ = os.WriteFile(filepath.Join(destDir, destName), data, 0o644)
	}
	copyOne("/etc/apt/sources.list", "shikari-system-sources.list")
	if ents, err := os.ReadDir("/etc/apt/sources.list.d"); err == nil {
		for _, e := range ents {
			if e.IsDir() {
				continue
			}
			if strings.HasSuffix(e.Name(), ".list") || strings.HasSuffix(e.Name(), ".sources") {
				copyOne(filepath.Join("/etc/apt/sources.list.d", e.Name()), "shikari-system-"+e.Name())
			}
		}
	}
}

// kaliListsFresh reports whether the home lists were refreshed
// recently enough to skip `apt-get update`. Kali rolling moves
// daily and stale lists 404 on download, so the window is a
// day; a download failure forces one refresh + retry anyway.
func kaliListsFresh(state string) bool {
	st, err := os.Stat(filepath.Join(state, "lists", "http.kali.org_kali_dists_kali-rolling_InRelease"))
	if err != nil {
		return false
	}
	return time.Since(st.ModTime()) < 24*time.Hour
}

var kaliHomeUpdateOnce sync.Once
var kaliHomeUpdateErr error
var kaliHomeForceOnce sync.Once
var kaliHomeForceErr error

// runKaliHomeAptUpdate runs `apt-get update` confined to the
// home state (seam for tests).
var runKaliHomeAptUpdate = func(state string) error {
	aptGet, err := sysToolPath("apt-get")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	args := append(kaliHomeAptOpts(state), "update")
	cmd := exec.CommandContext(ctx, aptGet, args...)
	cmd.Env = aptEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("home-dir apt-get update failed: %w\n%s", err, tailString(string(out), 2048))
	}
	return nil
}

// kaliCandidateExists reports whether pkg has an installation
// candidate in the home-state lists.
func kaliCandidateExists(state, pkg string) bool {
	aptCache, err := sysToolPath("apt-cache")
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	args := append(kaliHomeAptOpts(state), "policy", pkg)
	cmd := exec.CommandContext(ctx, aptCache, args...)
	cmd.Env = aptEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Candidate:") {
			return !strings.Contains(line, "(none)")
		}
	}
	return false
}

// ensureKaliHomeLists refreshes the home lists at most once
// per process (and not at all when they are fresh). A partial
// update failure is tolerated when pkg still has a candidate
// (one dead mirror must not block the lane); otherwise the
// update error is returned named.
func ensureKaliHomeLists(state, pkg string, force bool) error {
	if force {
		kaliHomeForceOnce.Do(func() { kaliHomeForceErr = runKaliHomeAptUpdate(state) })
		if kaliHomeForceErr != nil && !kaliCandidateExists(state, pkg) {
			return kaliHomeForceErr
		}
		return nil
	}
	if kaliListsFresh(state) {
		return nil
	}
	kaliHomeUpdateOnce.Do(func() { kaliHomeUpdateErr = runKaliHomeAptUpdate(state) })
	if kaliHomeUpdateErr != nil && !kaliCandidateExists(state, pkg) {
		return kaliHomeUpdateErr
	}
	return nil
}

// kaliDepClosure is aptDepClosure against the home-state lists.
func kaliDepClosure(state, pkg string) []string {
	aptCache, err := sysToolPath("apt-cache")
	if err != nil {
		return []string{pkg}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	args := append(kaliHomeAptOpts(state), "depends", "--recurse",
		"--no-recommends", "--no-suggests", "--no-conflicts",
		"--no-breaks", "--no-replaces", "--no-enhances", pkg)
	cmd := exec.CommandContext(ctx, aptCache, args...)
	cmd.Env = aptEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return []string{pkg}
	}
	seen := map[string]bool{pkg: true}
	closure := []string{pkg}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		var dep string
		if strings.HasPrefix(line, "Depends: ") {
			dep = strings.TrimSpace(strings.TrimPrefix(line, "Depends: "))
		} else if strings.HasPrefix(line, "PreDepends: ") {
			dep = strings.TrimSpace(strings.TrimPrefix(line, "PreDepends: "))
		} else {
			continue
		}
		// Alternatives ("a | b") and virtuals (<foo>): apt-cache
		// lists each alternative on its own line in recurse
		// mode; a literal "a | b" token is not downloadable.
		if dep == "" || strings.HasPrefix(dep, "<") || strings.Contains(dep, "|") || seen[dep] {
			continue
		}
		seen[dep] = true
		closure = append(closure, dep)
	}
	return closure
}

// kaliDownloadPkgs is aptDownloadPkgs against the home state.
func kaliDownloadPkgs(state string, pkgs []string, cacheDir string) ([]string, error) {
	// Cache hit: every closure .deb already in the persistent
	// cache — skip the network entirely (reinstall/repair and
	// shared closures across Kali tools stay fast offline).
	if files, err := aptDownloadList(cacheDir); err == nil && len(files) > 0 {
		byName := map[string]string{}
		for _, f := range files {
			byName[strings.SplitN(strings.TrimSuffix(f, ".deb"), "_", 2)[0]] = f
		}
		var cached []string
		all := true
		for _, pkg := range pkgs {
			f, ok := byName[pkg]
			if !ok {
				all = false
				break
			}
			cached = append(cached, f)
		}
		if all && len(cached) > 0 {
			return cached, nil
		}
	}
	aptGet, err := sysToolPath("apt-get")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	args := append(kaliHomeAptOpts(state), "download")
	args = append(args, pkgs...)
	cmd := exec.CommandContext(ctx, aptGet, args...)
	cmd.Dir = cacheDir
	cmd.Env = aptEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("home-dir apt-get download %s failed: %w\n%s", strings.Join(pkgs, " "), err, tailString(string(out), 2048))
	}
	want := map[string]bool{}
	for _, p := range pkgs {
		want[p] = true
	}
	files, err := aptDownloadList(cacheDir)
	if err != nil {
		return nil, err
	}
	var fetched []string
	for _, f := range files {
		name := strings.SplitN(strings.TrimSuffix(f, ".deb"), "_", 2)[0]
		if want[name] {
			fetched = append(fetched, f)
		}
	}
	return fetched, nil
}

// kaliHomeDownloadFn is the seam downloadAptClosure calls for
// Kali-subset packages (tests stub it; a unit test must never
// run a real home-dir apt update).
var kaliHomeDownloadFn = downloadKaliHomeClosure

// downloadKaliHomeClosure downloads a Kali-subset package and
// its dependency closure as .debs into cacheDir using only the
// home-dir apt state — no sudo, no /etc/apt or /var/lib/apt
// writes. One forced list refresh + retry on failure (rolling
// versions move under stale lists).
func downloadKaliHomeClosure(pkg, cacheDir string) ([]string, error) {
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, fmt.Errorf("kali home apt %s: cannot create cache dir %s: %w", pkg, cacheDir, err)
	}
	state, err := setupKaliHomeAptState()
	if err != nil {
		return nil, fmt.Errorf("kali home apt %s: %w", pkg, err)
	}
	// pkgcache/srcpkgcache .bin files are derived caches apt
	// regenerates; they measured 172 MB in the fresh proof and
	// must not squat in the home state between installs.
	defer func() {
		for _, f := range []string{"pkgcache.bin", "srcpkgcache.bin"} {
			_ = os.Remove(filepath.Join(state, "cache", f))
		}
	}()
	if err := ensureKaliHomeLists(state, pkg, false); err != nil {
		return nil, fmt.Errorf("kali home apt %s: %w — SHIKARI never runs sudo; a working system binary is counted as installed if you install %s yourself", pkg, err, pkg)
	}
	fetched, err := kaliDownloadPkgs(state, kaliDepClosure(state, pkg), cacheDir)
	if err == nil && len(fetched) > 0 {
		return fetched, nil
	}
	// Stale rolling lists 404 / lose candidates: one forced
	// refresh, then retry once.
	if uerr := ensureKaliHomeLists(state, pkg, true); uerr != nil {
		return nil, fmt.Errorf("kali home apt %s: %w (first attempt: %v)", pkg, uerr, err)
	}
	fetched, err = kaliDownloadPkgs(state, kaliDepClosure(state, pkg), cacheDir)
	if err != nil {
		return nil, fmt.Errorf("kali home apt %s: %w — home-dir apt state at %s, no sudo used; SHIKARI never runs sudo", pkg, err, state)
	}
	if len(fetched) == 0 {
		return nil, fmt.Errorf("kali home apt %s: download reported success but no .deb for the closure landed in %s", pkg, cacheDir)
	}
	return fetched, nil
}
