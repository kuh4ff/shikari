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
	"errors"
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
		// Derived pkgcache .bin files measured 172 MB and
		// their write is what dies first on a tight home-dir
		// quota ("IO Error saving source cache" then every
		// apt-cache call fails, 25 Dec kali9 proof). Point
		// them at /dev/null: apt regenerates in memory.
		"-o", "Dir::Cache::pkgcache=/dev/null",
		"-o", "Dir::Cache::srcpkgcache=/dev/null",
		"-o", "APT::Sandbox::User=" + sandboxUser,
		"-o", "Acquire::Languages=none",
		// Keep indexes gzipped on disk: uncompressed Ubuntu+Kali
		// lists measured 269 MB in the fresh proof.
		"-o", "Acquire::GzipIndexes=true",
		"-o", "Acquire::IndexTargets::deb::DEP-11::DefaultEnabled=false",
		"-o", "Acquire::IndexTargets::deb::DEP-11-icons::DefaultEnabled=false",
		"-o", "Acquire::IndexTargets::deb::CNF::DefaultEnabled=false",
		// Socket timeouts + bounded retries (lane ALLRUN-B):
		// a dead mirror in the copied system sources (cogentco
		// on the audit VM) otherwise stalls `apt-get update`
		// for the full 15-minute context cap, then the retry
		// stalls again — nikto install burned 15+ min with
		// lists frozen at 36 MB. 60 s is an idle-socket
		// timeout, not a total-download cap, so a slow proxy
		// still completes large Packages files.
		"-o", "Acquire::http::Timeout=60",
		"-o", "Acquire::https::Timeout=60",
		"-o", "Acquire::Retries=2",
	}
}

// writeFileIfChanged writes data only when the file content
// differs. setupKaliHomeAptState runs on every Kali install;
// rewriting identical keyring/source/preference files made
// installs fail on a full home-dir quota before apt even
// started, even though the state was already correct
// (25 Dec kali9, wpscan).
func writeFileIfChanged(path string, data []byte, perm os.FileMode) error {
	if existing, err := os.ReadFile(path); err == nil &&
		string(existing) == string(data) {
		return nil
	}
	return os.WriteFile(path, data, perm)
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
	if err := writeFileIfChanged(keyringPath, kaliArchiveKeyring, 0o644); err != nil {
		return "", fmt.Errorf("kali home apt state: cannot write keyring: %w", err)
	}
	kaliList := fmt.Sprintf(kaliRollingSourceLine, keyringPath)
	if err := writeFileIfChanged(filepath.Join(state, "sources.list.d", "shikari-kali.list"), []byte(kaliList), 0o644); err != nil {
		return "", fmt.Errorf("kali home apt state: cannot write kali source: %w", err)
	}
	// Pin Kali below every system source: system versions win
	// wherever they exist (libc), Kali supplies only what the
	// system sources do not have. Exception: the Python stack
	// (python3*/libpython3*) is pinned ABOVE system, because a
	// Kali Python tool's compiled extensions are built for
	// Kali's python3 (3.13/3.14) and its library versions
	// (sslyze needs pydantic v2; Ubuntu 24.04 ships 1.10 and
	// python3.12, and python3-nassl's _nassl .so is
	// cpython-313/314 only — mixed closure ImportErrors,
	// proven 25 Dec kali9). libc still resolves to system:
	// Kali python3.14 needs libc6 >= 2.38, Ubuntu 24.04 has
	// 2.39. The launcher runs the prefix python3 for
	// /usr/bin/python3-shebang scripts (aptpersist.go).
	// ruby*/libruby* ride along for the same reason: with
	// complete ubuntu lists (gpgv fix, tools152 ek-run) the
	// pin-100 system ruby3.2 + ubuntu gems (activesupport
	// 6.1) won wpscan's closure while kali libruby3.3 came
	// in as ruby-ostruct provider — mixed stack, verify
	// died "ruby lib version doesn't match" and
	// activesupport >= 7.1 was missing. Kali ruby tools
	// need the kali ruby stack whole.
	// libssl3* rides along: Kali python3-cryptography's
	// _rust .so needs OPENSSL_3.2.0, Ubuntu 24.04 libssl is
	// 3.0 (proven 25 Dec kali9, sslyze ImportError).
	prefs := "Package: *\nPin: release a=kali-rolling\nPin-Priority: 100\n\n" +
		"Package: python3* libpython3* libssl3* ruby* libruby* john nikto\nPin: release a=kali-rolling\nPin-Priority: 600\n"
	if err := writeFileIfChanged(filepath.Join(state, "preferences"), []byte(prefs), 0o644); err != nil {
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

// kaliDepClosure is aptDepClosure against the home-state lists,
// including the same named aptClosureExtraPackages merge as the
// system route (dnsrecon -> python3-pkg-resources): an
// undeclared runtime import is missing from the extracted
// prefix whichever route downloaded the closure.
// An apt-cache failure is a named error, never a silent
// single-package "closure": the 25 Dec kali9 commix install
// degraded to [commix] when apt-cache died on the pkgcache
// quota write, extracted only commix itself, and then
// verify-failed with a misleading hardcoded-path message.
func kaliDepClosure(state, pkg string) ([]string, error) {
	closure, err := kaliDepClosureRaw(state, pkg)
	if err != nil {
		return nil, err
	}
	return mergeAptClosureExtras(closure, pkg, func(extra string) ([]string, error) {
		return kaliDepClosureRaw(state, extra)
	})
}

func kaliDepClosureRaw(state, pkg string) ([]string, error) {
	aptCache, err := sysToolPath("apt-cache")
	if err != nil {
		return nil, err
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
		return nil, fmt.Errorf("apt-cache depends %s failed: %w\n%s", pkg, err, tailString(string(out), 1024))
	}
	return parseAptDependsClosure(out, pkg), nil
}

// kaliCandidateVersions returns pkg -> candidate version from
// one apt-cache policy call, or nil when policy fails (caller
// then falls back to name-only cache matching).
func kaliCandidateVersions(state string, pkgs []string) map[string]string {
	if _, err := os.Stat(filepath.Join(state, "lists")); err != nil {
		return nil // no home lists: policy would answer from system state
	}
	aptCache, err := sysToolPath("apt-cache")
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	args := append(kaliHomeAptOpts(state), "policy")
	args = append(args, pkgs...)
	cmd := exec.CommandContext(ctx, aptCache, args...)
	cmd.Env = aptEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil
	}
	versions := map[string]string{}
	pkg := ""
	for _, line := range strings.Split(string(out), "\n") {
		if line != "" && !strings.HasPrefix(line, " ") && strings.HasSuffix(line, ":") {
			pkg = strings.TrimSuffix(line, ":")
			continue
		}
		trimmed := strings.TrimSpace(line)
		if pkg != "" && strings.HasPrefix(trimmed, "Candidate:") {
			v := strings.TrimSpace(strings.TrimPrefix(trimmed, "Candidate:"))
			if v != "" && v != "(none)" {
				versions[pkg] = v
			}
			pkg = ""
		}
	}
	if len(versions) == 0 {
		return nil
	}
	return versions
}

// aptPolicyInfo is one package's apt-cache policy summary.
type aptPolicyInfo struct {
	installed    string
	downloadable bool // a version-table source line with a URL
}

// parseAptPolicyInfo parses `apt-cache policy` output into
// pkg -> installed version + whether any version is actually
// downloadable from a configured source. A package can have a
// candidate that exists only in /var/lib/dpkg/status (already
// installed on the system, absent from the home lists because
// that suite's index never landed — libjpeg8 8c-2ubuntu11 in
// the 25 Dec kali9 ghidra proof: noble base lists missing,
// candidate only from dpkg status). `apt-get download` then
// dies with "Can't find a source to download" and takes the
// whole closure with it, even though the system copy already
// satisfies the dependency.
func parseAptPolicyInfo(out []byte) map[string]aptPolicyInfo {
	infos := map[string]aptPolicyInfo{}
	pkg := ""
	for _, line := range strings.Split(string(out), "\n") {
		if line != "" && !strings.HasPrefix(line, " ") && strings.HasSuffix(line, ":") {
			pkg = strings.TrimSuffix(line, ":")
			if _, ok := infos[pkg]; !ok {
				infos[pkg] = aptPolicyInfo{}
			}
			continue
		}
		if pkg == "" {
			continue
		}
		trimmed := strings.TrimSpace(line)
		info := infos[pkg]
		if strings.HasPrefix(trimmed, "Installed:") {
			info.installed = strings.TrimSpace(strings.TrimPrefix(trimmed, "Installed:"))
		}
		// Version-table source lines look like
		// "100 https://http.kali.org/kali kali-rolling/main amd64 Packages"
		// or "100 /var/lib/dpkg/status" (not downloadable).
		if strings.Contains(trimmed, "://") && strings.HasSuffix(trimmed, "Packages") {
			info.downloadable = true
		}
		infos[pkg] = info
	}
	return infos
}

// kaliSystemSatisfiedPkgs returns the closure packages that are
// already installed on the system but have no downloadable
// source in the home lists. Dropping exactly those from the
// download set is safe: the system copy satisfies the dep, and
// one source-less package must not fail the whole closure
// (ghidra/libjpeg8, 25 Dec kali9). A package that is neither
// installed nor downloadable stays in the set so the download
// error surfaces named instead of a silent broken extract.
// The first package (the tool itself) is never dropped.
func kaliSystemSatisfiedPkgs(state string, pkgs []string) map[string]bool {
	if len(pkgs) < 2 {
		return nil
	}
	if _, err := os.Stat(filepath.Join(state, "lists")); err != nil {
		return nil
	}
	aptCache, err := sysToolPath("apt-cache")
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	args := append(kaliHomeAptOpts(state), "policy")
	args = append(args, pkgs...)
	cmd := exec.CommandContext(ctx, aptCache, args...)
	cmd.Env = aptEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil
	}
	infos := parseAptPolicyInfo(out)
	drop := map[string]bool{}
	for _, pkg := range pkgs[1:] {
		info, ok := infos[pkg]
		if ok && !info.downloadable && info.installed != "" && info.installed != "(none)" {
			drop[pkg] = true
		}
	}
	if len(drop) == 0 {
		return nil
	}
	return drop
}

// debLooksValid reports whether a cached .deb is a readable
// Debian archive (dpkg-deb --info succeeds). A proxy-truncated
// download leaves a size>0 corrupt .deb in the cache; the old
// size-only cache hit then fed it to every later closure
// (jadx + zaproxy both died "tar: Unexpected EOF" on the same
// truncated openjdk-21-jre-headless .deb, tools152 run2).
// --info only reads the control archive at the front of the
// .deb, so a data-archive truncation still passes here; that
// case is caught at extract time, where the corrupt .deb is
// deleted so the retry re-downloads it (aptpersist.go
// aptExtractErrorIsCorruptDeb, ghidra lane 25 Dec).
func debLooksValid(path string) bool {
	dpkgDeb, err := sysToolPath("dpkg-deb")
	if err != nil {
		return true // cannot judge; extract will name it
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, dpkgDeb, "--info", path)
	cmd.Env = aptEnv()
	return cmd.Run() == nil
}

// kaliDownloadPkgs is aptDownloadPkgs against the home state.
func kaliDownloadPkgs(state string, pkgs []string, cacheDir string) ([]string, error) {
	return kaliDownloadPkgsChunked(state, pkgs, cacheDir, nil)
}

// kaliDownloadPkgsChunked is kaliDownloadPkgs with an optional
// chunk consumer (aptChunkFn, install-next3 quota peak fix):
// cached .debs are delivered first (extract + prune frees
// their space), then missing packages download in bounded
// chunks, each chunk delivered before the next downloads.
func kaliDownloadPkgsChunked(state string, pkgs []string, cacheDir string, onChunk aptChunkFn) ([]string, error) {
	if drop := kaliSystemSatisfiedPkgs(state, pkgs); len(drop) > 0 {
		kept := pkgs[:1]
		for _, pkg := range pkgs[1:] {
			if !drop[pkg] {
				kept = append(kept, pkg)
			}
		}
		pkgs = kept
	}
	// Already-extracted closure packages are not re-downloaded:
	// the extracted marker (candidate-version exact) proves the
	// prefix already carries them, and on a tight home quota
	// re-downloading a shared JRE/ruby closure just to skip its
	// extraction is what dies (ghidra 488M .deb + 697M extract,
	// 25 Dec kali9 rerun). The .deb cache may legitimately be
	// pruned between installs; repair then names the missing
	// cache .deb instead of faking it. Only applied when the
	// candidate version is known, so a version move re-fetches.
	if candidates := kaliCandidateVersions(state, pkgs); candidates != nil {
		markerDir := filepath.Join(AptRootDir(), ".shikari-extracted")
		var kept []string
		for _, pkg := range pkgs {
			v, ok := candidates[pkg]
			if ok {
				enc := strings.ReplaceAll(v, ":", "%3a")
				if matches, _ := filepath.Glob(filepath.Join(markerDir, pkg+"_"+enc+"_*.deb.sha256")); len(matches) > 0 {
					continue
				}
			}
			kept = append(kept, pkg)
		}
		if len(kept) == 0 {
			return nil, nil
		}
		pkgs = kept
	}
	// Cache hit: closure .debs already in the persistent cache
	// are not re-downloaded (reinstall/repair and shared
	// closures across Kali tools stay fast offline; a partial
	// closure interrupted by quota only fetches what is
	// missing). A zero-byte .deb is a truncated download, not
	// a cache hit (tzdata 0 B, 25 Dec kali9 proof).
	var cached, missing []string
	var candidates map[string]string
	if files, err := aptDownloadList(cacheDir); err == nil && len(files) > 0 {
		// A cached .deb only counts when its version is the
		// current candidate: the python-stack pin change
		// (25 Dec kali9) made name-only hits return the old
		// Ubuntu python3-pydantic 1.10 deb for a closure that
		// now resolves pydantic 2.x from Kali. Epochs are
		// %-encoded in .deb filenames (libcrypt1 1%3a...).
		candidates = kaliCandidateVersions(state, pkgs)
		byName := map[string]string{}
		for _, f := range files {
			if st, serr := os.Stat(filepath.Join(cacheDir, f)); serr == nil && st.Size() > 0 {
				if !debLooksValid(filepath.Join(cacheDir, f)) {
					_ = os.Remove(filepath.Join(cacheDir, f))
					continue
				}
				name := strings.SplitN(strings.TrimSuffix(f, ".deb"), "_", 2)[0]
				if candidates != nil {
					if v, ok := candidates[name]; ok {
						enc := strings.ReplaceAll(v, ":", "%3a")
						if !strings.HasPrefix(f, name+"_"+enc+"_") {
							continue
						}
					}
				}
				byName[name] = f
			}
		}
		for _, pkg := range pkgs {
			if f, ok := byName[pkg]; ok {
				cached = append(cached, f)
			} else {
				missing = append(missing, pkg)
			}
		}
	} else {
		missing = pkgs
	}
	if len(missing) == 0 && len(cached) > 0 {
		if err := deliverAptChunks(cached, onChunk); err != nil {
			return cached, err
		}
		return cached, nil
	}
	// Streaming: cached .debs extract + prune first, freeing
	// their cache space before any new download lands.
	fetchedAll := append([]string{}, cached...)
	if err := deliverAptChunks(cached, onChunk); err != nil {
		return fetchedAll, err
	}
	aptGet, err := sysToolPath("apt-get")
	if err != nil {
		return nil, err
	}
	chunks := [][]string{missing}
	if onChunk != nil {
		chunks = aptChunks(missing, aptDownloadChunkPkgs)
	}
	seen := map[string]bool{}
	for _, f := range fetchedAll {
		seen[f] = true
	}
	for _, chunk := range chunks {
		// 60m per chunk, not 15m: a slow proxy delivers a
		// giant .deb (openjdk-25-jdk-headless 89M) at ~4M/min,
		// so a 15m cap kills apt-get mid-file and leaves a
		// truncated final-name .deb (ghidra lane, 25 Dec).
		// Stall safety is Acquire::http::Timeout in the opts,
		// not this total cap.
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Minute)
		args := append(kaliHomeAptOpts(state), "download")
		args = append(args, chunk...)
		cmd := exec.CommandContext(ctx, aptGet, args...)
		cmd.Dir = cacheDir
		cmd.Env = aptEnv()
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			return fetchedAll, fmt.Errorf("home-dir apt-get download %s failed: %w\n%s", strings.Join(chunk, " "), err, tailString(string(out), 2048))
		}
		want := map[string]bool{}
		for _, p := range chunk {
			want[p] = true
		}
		files, err := aptDownloadList(cacheDir)
		if err != nil {
			return fetchedAll, err
		}
		var chunkFiles []string
		for _, f := range files {
			name := strings.SplitN(strings.TrimSuffix(f, ".deb"), "_", 2)[0]
			if want[name] && !seen[f] {
				// Same candidate-version filter as the cache hit:
				// a stale wrong-version .deb sitting in the cache
				// must not be extracted alongside the fresh one.
				if candidates != nil {
					if v, ok := candidates[name]; ok {
						enc := strings.ReplaceAll(v, ":", "%3a")
						if !strings.HasPrefix(f, name+"_"+enc+"_") {
							continue
						}
					}
				}
				if st, serr := os.Stat(filepath.Join(cacheDir, f)); serr == nil && st.Size() > 0 {
					seen[f] = true
					chunkFiles = append(chunkFiles, f)
					fetchedAll = append(fetchedAll, f)
				}
			}
		}
		if onChunk != nil {
			if err := onChunk(chunkFiles); err != nil {
				return fetchedAll, fmt.Errorf("%w: %v", errAptChunkFailed, err)
			}
		}
	}
	return fetchedAll, nil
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
	return downloadKaliHomeClosureChunked(pkg, cacheDir, nil)
}

func downloadKaliHomeClosureChunked(pkg, cacheDir string, onChunk aptChunkFn) ([]string, error) {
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
		for _, pat := range []string{"pkgcache.bin*", "srcpkgcache.bin*"} {
			// Glob, not exact names: a quota-interrupted apt
			// leaves pkgcache.bin.<rand> temp files behind
			// (156 MB measured, 25 Dec kali9 proof).
			matches, _ := filepath.Glob(filepath.Join(state, "cache", pat))
			for _, f := range matches {
				_ = os.Remove(f)
			}
		}
	}()
	if err := ensureKaliHomeLists(state, pkg, false); err != nil {
		return nil, fmt.Errorf("kali home apt %s: %w — SHIKARI never runs sudo; a working system binary is counted as installed if you install %s yourself", pkg, err, pkg)
	}
	closure, cerr := kaliDepClosure(state, pkg)
	var fetched []string
	if cerr != nil {
		err = cerr
	} else {
		fetched, err = kaliDownloadPkgsChunked(state, closure, cacheDir, onChunk)
	}
	// Empty fetched with no error means every closure package
	// was already extracted (marker) or system-satisfied:
	// nothing to download is success, not stale lists. The
	// caller's binary lookup + verify still judge the result.
	if err == nil {
		return fetched, nil
	}
	if err != nil && errors.Is(err, errAptChunkFailed) {
		// Extract/prune failed mid-chunk (quota is the usual
		// cause): a lists refresh cannot fix that and only
		// burns more quota. Already-extracted chunks stay
		// marker-proven, so the retry resumes where it stopped.
		return nil, fmt.Errorf("kali home apt %s: %w", pkg, err)
	}
	if err != nil && strings.Contains(err.Error(), "signal: killed") {
		// Download hit the chunk time cap (slow proxy, giant
		// .deb): a lists refresh cannot fix that. Partial
		// cache is kept; the retry resumes from extracted
		// markers and re-fetches only what is missing (a
		// truncated partial .deb is deleted at extract time,
		// aptExtractErrorIsCorruptDeb).
		return nil, fmt.Errorf("kali home apt %s: download timed out — slow mirror/proxy, retry resumes from partial cache: %w", pkg, err)
	}
	if err != nil && strings.Contains(err.Error(), "Disk quota exceeded") {
		// Quota is not stale lists: a forced apt-get update
		// only burns more quota/time (jadx retry loop,
		// 25 Dec kali9). Name it and stop; partial cache
		// makes the next attempt fetch only what is missing.
		return nil, fmt.Errorf("kali home apt %s: disk quota exceeded during download — free home-dir space and retry (partial .deb cache is kept): %w", pkg, err)
	}
	// Stale rolling lists 404 / lose candidates: one forced
	// refresh, then retry once.
	if uerr := ensureKaliHomeLists(state, pkg, true); uerr != nil {
		return nil, fmt.Errorf("kali home apt %s: %w (first attempt: %v)", pkg, uerr, err)
	}
	closure, cerr = kaliDepClosure(state, pkg)
	if cerr != nil {
		return nil, fmt.Errorf("kali home apt %s: %w (first attempt: %v)", pkg, cerr, err)
	}
	fetched, err = kaliDownloadPkgsChunked(state, closure, cacheDir, onChunk)
	if err != nil {
		return nil, fmt.Errorf("kali home apt %s: %w — home-dir apt state at %s, no sudo used; SHIKARI never runs sudo", pkg, err, state)
	}
	return fetched, nil
}
