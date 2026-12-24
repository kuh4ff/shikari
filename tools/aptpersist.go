// Persistent apt installs (plan/71): the VM wipes the system apt
// layer on every replacement, so `apt-get install` into /usr is
// money thrown away — the tool was 199 installed, then 132 after
// one reboot. The persistent installer never installs into the
// system. Instead it downloads the package AND its dependency
// closure as .debs, caches them under <repo>/.apt-cache (home dir,
// survives), extracts them with `dpkg-deb --fsys-tarfile` piped
// into `tar --no-same-owner -x` into <repo>/.apt-root (home dir,
// survives), and writes a small launcher into the
// bundled bin/ dir that sets LD_LIBRARY_PATH to the prefix's lib
// dirs and execs the extracted binary. A VM restart then costs
// one re-extract from the cache — no apt lists, no mirror, no
// root package operation — and `tools repair` does exactly that.
//
// Tools whose .deb cannot run extracted (hardcoded /usr/share
// data paths with no env override, systemd units, kernel
// modules) are NOT faked as installed: the post-install Verify
// fails loudly and the tool lands on the cannot-persist list
// (plan/71). Packages that are not in the Ubuntu sources at all
// (Kali-only) cannot even be downloaded; they are listed in
// tools/apt-unavailable.json and repair reports them as
// "unavailable — reinstall on demand", never as installed.
package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// AptRootEnv / AptCacheEnv override the persistent prefix and
// the .deb cache (tests).
const (
	AptRootEnv  = "SHIKARI_TOOLS_APT_ROOT"
	AptCacheEnv = "SHIKARI_TOOLS_APT_CACHE"
)

// AptRootDir is the persistent extraction prefix:
// <repo>/.apt-root (next to the bundled dir, inside the home
// dir, survives VM replacement). Dot-prefixed on purpose: the
// go tool ignores dot-directories, so `go build ./...` never
// tries to compile the Go sources some .debs ship (git's
// contrib, and friends) — plain "apt-root" leaked those into
// the build. The layout mirrors /usr: .apt-root/usr/bin,
// .apt-root/usr/lib/x86_64-linux-gnu, .apt-root/usr/share.
func AptRootDir() string {
	if d := os.Getenv(AptRootEnv); d != "" {
		return d
	}
	return filepath.Join(filepath.Dir(BundledDir()), ".apt-root")
}

// AptCacheDir is where downloaded .debs are kept persistently:
// <repo>/.apt-cache (dot-prefixed for the same go-tool reason).
// Repair re-extracts from here with no network and no apt lists.
func AptCacheDir() string {
	if d := os.Getenv(AptCacheEnv); d != "" {
		return d
	}
	return filepath.Join(filepath.Dir(BundledDir()), ".apt-cache")
}

// aptDataEnv maps a binary to extra environment assignments the
// launcher must set so the extracted binary finds its data
// files inside the prefix instead of the (wiped) /usr/share.
// A tool whose data path has no env override and is hardcoded
// to /usr/share fails Verify after install and goes on the
// cannot-persist list instead of being faked.
var aptDataEnv = map[string][]string{
	// nmap reads $NMAPDIR first, then its compiled-in datadir.
	"nmap": {"NMAPDIR=\"$ROOT/usr/share/nmap\""},
}

// aptBinDirs are the prefix subdirs searched for the real
// binary, in order.
var aptBinDirs = []string{"usr/bin", "usr/sbin", "usr/games", "bin", "sbin"}

// aptLibDirs are the prefix subdirs that may hold shared
// libraries, in order. Only dirs that exist are added to
// LD_LIBRARY_PATH by the launcher.
var aptLibDirs = []string{
	"usr/lib/x86_64-linux-gnu",
	"usr/lib",
	"lib/x86_64-linux-gnu",
	"lib",
}

// findAptBinary locates the named binary inside an extraction
// prefix. It returns the path relative to the prefix root
// ("usr/bin/dig") and true, or ("", false).
// Some Debian packages ship the real binary under a variant
// name and create the plain name only via update-alternatives
// in postinst — which dpkg-deb -x never runs (socat:
// /usr/bin/nc.traditional; /usr/bin/nc is an alternatives
// symlink). When the exact name is absent it falls back to a
// single <binary>.<variant> match, preferring the
// .traditional / .openbsd variants; an ambiguous match
// returns false and the caller reports the candidates.
func findAptBinary(root, binary string) (string, bool) {
	candidates := []string{binary}
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(binary), ".exe") {
		candidates = append(candidates, binary+".exe")
	}
	for _, dir := range aptBinDirs {
		for _, cand := range candidates {
			rel := filepath.Join(dir, cand)
			if isExecutableBinary(filepath.Join(root, rel)) {
				return rel, true
			}
		}
	}
	var variants []string
	for _, dir := range aptBinDirs {
		entries, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasPrefix(e.Name(), binary+".") {
				continue
			}
			rel := filepath.Join(dir, e.Name())
			if isExecutableBinary(filepath.Join(root, rel)) {
				variants = append(variants, rel)
			}
		}
	}
	if len(variants) == 1 {
		return variants[0], true
	}
	if len(variants) > 1 {
		for _, pref := range []string{".traditional", ".openbsd"} {
			for _, v := range variants {
				if strings.HasSuffix(v, pref) {
					return v, true
				}
			}
		}
	}
	return "", false
}

// existingAptLibDirs returns the lib dirs that exist under root,
// as $ROOT-relative paths.
func existingAptLibDirs(root string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(d string) {
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	for _, d := range aptLibDirs {
		if st, err := os.Stat(filepath.Join(root, d)); err == nil && st.IsDir() {
			add(d)
			// Multiarch subdirs hold real libs (adb:
			// usr/lib/x86_64-linux-gnu/android/libbase.so.0);
			// without them the launcher dies on the loader.
			if entries, err := os.ReadDir(filepath.Join(root, d)); err == nil {
				for _, e := range entries {
					if e.IsDir() {
						add(d + "/" + e.Name())
					}
				}
			}
		}
	}
	return out
}

// writeAptLauncher writes <bundled>/<binary>: a small shell
// script that sets LD_LIBRARY_PATH to the prefix lib dirs (plus
// any per-tool data env) and execs the extracted binary. It
// mirrors the pip launcher pattern (same shape, same "do not
// edit by hand" header). ROOT is computed from $0, like the pip
// launcher, so the whole tree stays relocatable; moving the
// tree requires `tools repair` to rewrite launchers.
func writeAptLauncher(entry *Tool, realRel string) (string, error) {
	dest := filepath.Join(BundledDir(), entry.Binary)
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&b, "# shikari-managed launcher for %s (apt package %s)\n", entry.Name, entry.Package)
	b.WriteString("# Persistent .apt-root extract (plan/71); do not edit by hand.\n")
	// dirname is an external command: a restricted caller
	// PATH would break the launcher before it runs anything.
	// Bootstrap a working PATH first (same fix as the pip
	// launcher below).
	b.WriteString("PATH=\"/usr/bin:/bin${PATH:+:$PATH}\"\n")
	b.WriteString("export PATH\n")
	b.WriteString("BUNDLED_DIR=\"$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\"\n")
	// The launcher must honour the same override the Go code
	// does (SHIKARI_TOOLS_APT_ROOT): otherwise an override
	// points extraction at one prefix and execution at another
	// (caught by TestRepairAptFromCache after the .apt-root
	// rename). Default is the .apt-root next to the bundled
	// dir, so a moved repo still works.
	b.WriteString("ROOT=\"${SHIKARI_TOOLS_APT_ROOT:-$(CDPATH= cd -- \"$BUNDLED_DIR/..\" && pwd)/.apt-root}\"\n")
	libs := existingAptLibDirs(AptRootDir())
	if len(libs) > 0 {
		var parts []string
		for _, d := range libs {
			parts = append(parts, "\"$ROOT/"+d+"\"")
		}
		fmt.Fprintf(&b, "LD_LIBRARY_PATH=%s${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}\n", strings.Join(parts, ":"))
		b.WriteString("export LD_LIBRARY_PATH\n")
	}
	for _, kv := range aptDataEnv[entry.Binary] {
		fmt.Fprintf(&b, "%s\n", kv)
	}
	fmt.Fprintf(&b, "exec \"$ROOT/%s\" \"$@\"\n", realRel)
	if err := os.WriteFile(dest, []byte(b.String()), 0o755); err != nil {
		return "", err
	}
	return dest, nil
}

// AptSourcesEnv overrides the recorded apt-sources dir (tests).
const AptSourcesEnv = "SHIKARI_TOOLS_APT_SOURCES"

// AptSourcesDir is where persistent copies of third-party apt
// source files live: <repo>/tools/apt-sources.
func AptSourcesDir() string {
	if d := os.Getenv(AptSourcesEnv); d != "" {
		return d
	}
	return filepath.Join(filepath.Dir(BundledDir()), "tools", "apt-sources")
}

// aptSourceRecord is one entry of tools/apt-sources.json.
type aptSourceRecord struct {
	File   string `json:"file"`
	Dest   string `json:"dest"`
	SHA256 string `json:"sha256"`
}

// aptSourcesFile is the record document.
type aptSourcesFile struct {
	Version int               `json:"version"`
	Sources []aptSourceRecord `json:"sources"`
}

// aptEnv returns an environment with a working system PATH
// for apt/dpkg subprocesses. dpkg shells out to tar/gzip, and
// apt methods shell out to dpkg — a restricted caller PATH
// would break them even when the binaries themselves resolve
// by absolute path (caught by TestRepairAptFromCache, whose
// PATH is emptied).
func aptEnv() []string {
	out := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "PATH=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "PATH=/usr/bin:/bin:/usr/sbin:/sbin")
}

// sysToolPath resolves a system tool (apt-get, dpkg-deb):
// PATH first, then the absolute /usr/bin + /bin locations.
// The persistent installer must not depend on the caller's
// PATH — a restricted PATH would otherwise break repair
// (caught by TestRepairAptFromCache, whose PATH is emptied).
func sysToolPath(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	for _, dir := range []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
		p := filepath.Join(dir, name)
		if isExecutableBinary(p) {
			return p, nil
		}
	}
	return "", fmt.Errorf("system tool %q not found (checked PATH, /usr/bin, /bin, /usr/sbin, /sbin)", name)
}

// runAptUpdate runs `apt-get update` (15 min timeout is set by
// the caller via ctx). Tests replace it with a stub that
// records the call — a real update is slow and needs the
// network.
var runAptUpdate = func(ctx context.Context) error {
	aptGet, err := sysToolPath("apt-get")
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, aptGet, "update")
	cmd.Env = aptEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("apt-get update failed: %w\n%s", err, tailString(string(out), 2048))
	}
	return nil
}

// ensureAptSources restores recorded third-party apt source
// files that are missing from the system (a VM replacement
// wipes /etc/apt/sources.list.d and the keyring together with
// the apt lists). Each copy is SHA-256-verified against the
// record before it is placed — a tampered copy is a loud
// error, never installed. It returns whether anything was
// restored; when true it already ran one `apt-get update`, so
// the caller must not run another. When nothing is missing it
// does nothing. The record file itself is the only authority:
// no source is ever invented.
func ensureAptSources() (bool, error) {
	dir := AptSourcesDir()
	recordPath := filepath.Join(dir, "..", "apt-sources.json")
	data, err := os.ReadFile(recordPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("apt sources: cannot read record %s: %w", recordPath, err)
	}
	var rec aptSourcesFile
	if err := json.Unmarshal(data, &rec); err != nil {
		return false, fmt.Errorf("apt sources: invalid record %s: %w", recordPath, err)
	}
	changed := false
	for _, s := range rec.Sources {
		if _, err := os.Stat(s.Dest); err == nil {
			continue
		}
		src := filepath.Join(dir, s.File)
		sum, err := sha256File(src)
		if err != nil {
			return false, fmt.Errorf("apt sources: cannot hash recorded copy %s: %w", src, err)
		}
		if sum != s.SHA256 {
			return false, fmt.Errorf("apt sources: recorded copy %s has SHA-256 %s, record says %s — refusing to restore a changed source file", src, sum, s.SHA256)
		}
		data, err := os.ReadFile(src)
		if err != nil {
			return false, fmt.Errorf("apt sources: cannot read recorded copy %s: %w", src, err)
		}
		if err := os.MkdirAll(filepath.Dir(s.Dest), 0o755); err != nil {
			return false, fmt.Errorf("apt sources: cannot create dir for %s: %w", s.Dest, err)
		}
		if err := os.WriteFile(s.Dest, data, 0o644); err != nil {
			return false, fmt.Errorf("apt sources: cannot restore %s: %w", s.Dest, err)
		}
		changed = true
	}
	if !changed {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if err := runAptUpdate(ctx); err != nil {
		return false, fmt.Errorf("apt sources: restored source files but %w", err)
	}
	return true, nil
}
func aptDownloadList(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(e.Name(), ".deb") {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// aptSourceMissing reports whether an apt failure means the
// package (or one of its deps) is not in the configured
// sources — the case where restoring the recorded sources and
// running one update can fix it. Apt phrases this several
// ways depending on whether the package is installed, merely
// listed, or unknown entirely.
func aptSourceMissing(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "Unable to locate package") ||
		strings.Contains(s, "Can't find a source to download") ||
		strings.Contains(s, "has no installation candidate")
}

// (Depends + PreDepends, recursive, no Recommends/Suggests),
// parsed from `apt-cache depends`. Virtual packages (<foo>)
// are dropped — they are satisfied by a real package that
// appears separately in the closure. The package itself is
// first in the list.
func aptDepClosure(pkg string) ([]string, error) {
	aptCache, err := sysToolPath("apt-cache")
	if err != nil {
		return []string{pkg}, nil // lists may be gone; the download step retries after update
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, aptCache, "depends", "--recurse",
		"--no-recommends", "--no-suggests", "--no-conflicts",
		"--no-breaks", "--no-replaces", "--no-enhances", pkg)
	cmd.Env = aptEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return []string{pkg}, nil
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
		if dep == "" || strings.HasPrefix(dep, "<") || seen[dep] {
			continue
		}
		seen[dep] = true
		closure = append(closure, dep)
	}
	return closure, nil
}

// aptDownloadPkgs downloads every named package's .deb into
// cacheDir with `apt-get download` (which fetches the .deb even
// when the package is already installed at the candidate
// version — unlike `install --download-only`, which skips
// already-installed packages and would leave the closure
// half-empty). It returns the .deb filenames in the cache that
// belong to the closure.
func aptDownloadPkgs(pkgs []string, cacheDir string) ([]string, error) {
	aptGet, err := sysToolPath("apt-get")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	args := append([]string{"download"}, pkgs...)
	cmd := exec.CommandContext(ctx, aptGet, args...)
	cmd.Dir = cacheDir
	cmd.Env = aptEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("apt-get download %s failed: %w\n%s", strings.Join(pkgs, " "), err, tailString(string(out), 2048))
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

// downloadAptClosure downloads pkg AND its dependency closure
// as .debs into cacheDir (created when needed) and returns the
// .deb filenames belonging to the closure. It uses `apt-get
// download` (not `install --download-only`, which silently
// skips already-installed packages — the base-image tools
// would come back with zero .debs). When a package is not in
// the sources it restores the recorded third-party sources
// (SHA-verified) and/or runs one `apt-get update`, then
// retries once; a second failure is a loud error naming the
// package.
func downloadAptClosure(pkg, cacheDir string) ([]string, error) {
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, fmt.Errorf("apt download %s: cannot create cache dir %s: %w", pkg, cacheDir, err)
	}
	closure, _ := aptDepClosure(pkg)
	fetched, err := aptDownloadPkgs(closure, cacheDir)
	if err == nil && len(fetched) > 0 {
		return fetched, nil
	}
	if err != nil && !aptSourceMissing(err) {
		return nil, err
	}
	// Not in the sources (or the lists are gone): restore the
	// recorded sources first (SHA-verified), then ALWAYS one
	// `apt-get update` — restoring the .list file is not
	// enough when the cached package lists are stale or
	// missing for that source — then retry once.
	if _, serr := ensureAptSources(); serr != nil {
		return nil, fmt.Errorf("apt download %s: %w", pkg, serr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if uerr := runAptUpdate(ctx); uerr != nil {
		return nil, fmt.Errorf("apt download %s: package not in sources and %w", pkg, uerr)
	}
	closure, _ = aptDepClosure(pkg)
	fetched, err = aptDownloadPkgs(closure, cacheDir)
	if err != nil {
		return nil, fmt.Errorf("apt download %s: %w", pkg, err)
	}
	if len(fetched) == 0 {
		return nil, fmt.Errorf("apt download %s: download reported success but no .deb for the closure landed in %s", pkg, cacheDir)
	}
	return fetched, nil
}

// extractDeb extracts one .deb into root. It never runs
// maintainer scripts and never touches the system —
// extraction only. It streams `dpkg-deb --fsys-tarfile` into
// `tar --no-same-owner -x` instead of plain `dpkg-deb -x`:
// the latter asks tar to restore the recorded uid/gid, and
// that chown fails with EPERM on filesystems / user
// namespaces where the recorded id is not mappable (the
// test's fake .deb records gid 65534/nogroup; real .debs
// record root:root and happen to work). Ownership of the
// extracted files is irrelevant — the launcher execs them as
// the current user — so --no-same-owner is correct here, and
// it also makes extraction work as a non-root user.
func extractDeb(debPath, root string) error {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return fmt.Errorf("cannot create .apt-root %s: %w", root, err)
	}
	dpkgDeb, err := sysToolPath("dpkg-deb")
	if err != nil {
		return err
	}
	tarBin, err := sysToolPath("tar")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	dpkg := exec.CommandContext(ctx, dpkgDeb, "--fsys-tarfile", debPath)
	dpkg.Env = aptEnv()
	tarCmd := exec.CommandContext(ctx, tarBin, "--no-same-owner", "-xf", "-", "-C", root)
	tarCmd.Env = aptEnv()
	r, w, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("extract %s: cannot create pipe: %w", filepath.Base(debPath), err)
	}
	dpkg.Stdout = w
	var dpkgErrBuf, tarErrBuf bytes.Buffer
	dpkg.Stderr = &dpkgErrBuf
	tarCmd.Stdin = r
	tarCmd.Stderr = &tarErrBuf
	if err := dpkg.Start(); err != nil {
		r.Close()
		w.Close()
		return fmt.Errorf("dpkg-deb --fsys-tarfile %s failed to start: %w", filepath.Base(debPath), err)
	}
	if err := tarCmd.Start(); err != nil {
		r.Close()
		w.Close()
		return fmt.Errorf("tar extract %s failed to start: %w", filepath.Base(debPath), err)
	}
	// The parent's copies of the pipe ends must close so the
	// children see EOF / a closed reader; the children's own
	// ends stay open until they exit.
	w.Close()
	r.Close()
	dpkgErr := dpkg.Wait()
	tarErr := tarCmd.Wait()
	if tarErr != nil {
		return fmt.Errorf("tar extract %s failed: %w\n%s", filepath.Base(debPath), tarErr, tailString(tarErrBuf.String(), 2048))
	}
	if dpkgErr != nil {
		return fmt.Errorf("dpkg-deb --fsys-tarfile %s failed: %w\n%s", filepath.Base(debPath), dpkgErr, tailString(dpkgErrBuf.String(), 2048))
	}
	return nil
}

// extractCachedDebs re-extracts the .debs recorded for a
// manifest entry from the persistent cache into the prefix.
// This is the fast repair path: no network, no apt lists.
// A deb missing from the cache is a loud error naming it.
func extractCachedDebs(entry *ManifestEntry) error {
	if len(entry.Debs) == 0 {
		return fmt.Errorf("no cached .debs recorded for %s — cannot repair without a download", entry.Name)
	}
	cache := AptCacheDir()
	root := AptRootDir()
	for _, d := range entry.Debs {
		p := filepath.Join(cache, d.File)
		if _, err := os.Stat(p); err != nil {
			return fmt.Errorf("cached .deb %s for %s is gone from %s — repair needs a download", d.File, entry.Name, cache)
		}
		if err := extractDeb(p, root); err != nil {
			return err
		}
	}
	return nil
}

// debInfoFor returns the recorded info (name, version, sha256,
// size) for a cached .deb file.
func debInfoFor(cacheDir, file string) (DebInfo, error) {
	p := filepath.Join(cacheDir, file)
	sum, err := sha256File(p)
	if err != nil {
		return DebInfo{}, err
	}
	st, err := os.Stat(p)
	if err != nil {
		return DebInfo{}, err
	}
	// <name>_<version>_<arch>.deb — version is the middle part.
	name := strings.TrimSuffix(file, ".deb")
	ver := ""
	if parts := strings.SplitN(name, "_", 3); len(parts) == 3 {
		name, ver = parts[0], parts[1]
	}
	return DebInfo{Name: name, Version: ver, SHA256: sum, Size: st.Size(), File: file}, nil
}

// installAptPersistent is the persistent apt installer (plan/71).
// It replaces the old system `apt-get install` entirely: nothing
// is ever installed into /usr again. Flow: download the package
// + dependency closure into the persistent .deb cache, extract
// every fetched .deb into the persistent prefix, find the real
// binary, write the bin/ launcher, verify. The returned result
// carries the fetched .debs so the manifest can record them for
// repair.
func installAptPersistent(entry *Tool) (*InstallResult, error) {
	if _, err := CheckDisk(); err != nil {
		return nil, err
	}
	cache := AptCacheDir()
	root := AptRootDir()
	fetched, err := downloadAptClosure(entry.Package, cache)
	if err != nil {
		return nil, fmt.Errorf("install %s: %w", entry.Name, err)
	}
	var debs []DebInfo
	for _, f := range fetched {
		info, err := debInfoFor(cache, f)
		if err != nil {
			return nil, fmt.Errorf("install %s: cannot hash cached .deb %s: %w", entry.Name, f, err)
		}
		debs = append(debs, info)
		if err := extractDeb(filepath.Join(cache, f), root); err != nil {
			return nil, fmt.Errorf("install %s: %w", entry.Name, err)
		}
	}
	realRel, ok := findAptBinary(root, entry.Binary)
	if !ok {
		return nil, fmt.Errorf("install %s: extracted %s (%d .debs) but no binary named %q under %s/{usr/bin,usr/sbin,usr/games,bin,sbin} — and no unambiguous <binary>.<variant> (update-alternatives) match either", entry.Name, entry.Package, len(fetched), entry.Binary, root)
	}
	dest, err := writeAptLauncher(entry, realRel)
	if err != nil {
		return nil, fmt.Errorf("install %s: cannot write launcher: %w", entry.Name, err)
	}
	if good, _ := Verify(entry.Binary); !good {
		return nil, fmt.Errorf("install %s: extracted to %s but verification failed (no --version/--help output) — likely a hardcoded /usr path or a maintainer-script dependency; see plan/71 cannot-persist list", entry.Name, dest)
	}
	return &InstallResult{Name: entry.Name, Method: entry.Method, Path: dest, Status: "installed", Debs: debs}, nil
}

// repairAptFromCache re-extracts a manifest entry's cached .debs
// and rewrites its launcher. Used by the fast repair path.
func repairAptFromCache(entry *ManifestEntry) (string, error) {
	if err := extractCachedDebs(entry); err != nil {
		return "", err
	}
	cat, err := DefaultCatalog()
	if err != nil {
		return "", err
	}
	tool := cat.Lookup(entry.Name)
	if tool == nil {
		return "", fmt.Errorf("repair %s: no longer in the catalog — cannot rewrite its launcher", entry.Name)
	}
	realRel, ok := findAptBinary(AptRootDir(), entry.Binary)
	if !ok {
		return "", fmt.Errorf("repair %s: re-extracted %d cached .debs but binary %q is still not in the prefix", entry.Name, len(entry.Debs), entry.Binary)
	}
	dest, err := writeAptLauncher(tool, realRel)
	if err != nil {
		return "", fmt.Errorf("repair %s: cannot rewrite launcher: %w", entry.Name, err)
	}
	if good, _ := Verify(entry.Binary); !good {
		return "", fmt.Errorf("repair %s: re-extracted but verification failed (no --version/--help output)", entry.Name)
	}
	return dest, nil
}
