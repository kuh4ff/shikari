package tools

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// Source labels returned by Resolve — what `tools list` prints
// as "installed via <label>".
const (
	SourceBundled      = "bundled"
	SourceToolsDir     = "SHIKARI_TOOLS_DIR"
	SourceWorkspaceBin = "~/workspace/bin"
	SourceHomeBin      = "~/bin"
	SourceExeDir       = "exe-dir"
	SourcePATH         = "PATH"
	// SourceSrcBin: binary found in the source tree's bin/ dir
	// (fix wave lane B, 18 Dec 2026). Present on a dev machine,
	// NOT shipped in the dist bundle -- the label says so, so
	// "installed" counts never silently claim shipped coverage.
	SourceSrcBin = "src-bin (present in source tree bin, not shipped)"
)

// BundledDirEnv overrides the bundled dir (tests).
const BundledDirEnv = "SHIKARI_TOOLS_BUNDLED_DIR"

// repoRoot finds the shikari repo root from this package's own
// source file (compile-time path, valid when running from source
// via `go run` / `go test` / a binary built in this tree). It
// reports false when the source file is not on disk — an
// installed binary on another machine has no repo here.
func repoRoot() (string, bool) {
	_, file, _, ok := runtime.Caller(0)
	if !ok || file == "" {
		return "", false
	}
	if _, err := os.Stat(file); err != nil {
		return "", false
	}
	// file is <root>/tools/<this file>; root is two levels up.
	return filepath.Dir(filepath.Dir(file)), true
}

// BundledDir is where installs WRITE: always the per-user data
// dir ~/.local/share/shikari/tools, unless the user explicitly
// overrides it with $SHIKARI_TOOLS_BUNDLED_DIR.
//
// NEXT24 root fix: the old order preferred <exe-dir>/bin,
// <exe-dir>/tools, then <repo>/bin (compile-time source path).
// A fresh user running a binary built in a source tree -- or
// sitting beside any bin/ or tools/ folder -- got installs
// written into src/bin + src/tools/installed.json (interactsh,
// NEXT23 live): cwd/exe-layout dependent, possibly read-only
// (Program Files, /usr/local), and invisible to the next run
// from a different layout. The user data dir is the same from
// every cwd and every exe location, per-user, no admin.
//
// Reading is unchanged: Resolve still searches the exe dir,
// parent bin/, and the source-tree bin/ (labelled not-shipped),
// so shipped/dev binaries keep resolving -- they just no longer
// receive writes. Existing installs in ~/.local/share/shikari/
// tools are exactly where they always were.
//
// The path is returned even when the directory does not exist
// yet — Install creates it. Callers must Stat before assuming
// binaries are there.
func BundledDir() string {
	if d := os.Getenv(BundledDirEnv); d != "" {
		return d
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".local", "share", "shikari", "tools")
	}
	// No home dir (broken service account): an ABSOLUTE temp
	// fallback, never the old cwd-relative ".local/share/..."
	// that wrote into whatever directory the user happened to
	// launch from. Persistence is degraded here and the path
	// itself says so wherever it is printed.
	return filepath.Join(os.TempDir(), "shikari-tools")
}

// SrcBinDir returns the source tree's bin/ directory when this
// machine actually has the source tree, else "". Derivation is
// exe/source-relative only, never a hard-coded dev path:
//  1. <repo>/bin when the compile-time source file is on disk
//     (repoRoot) and that bin/ exists and is not already the
//     bundled dir;
//  2. <exe-dir>/../shikari-src/bin when the sibling dir carries
//     a go.mod (source-tree marker) and bin/ exists -- the
//     dist-next-to-src layout (dist/shikari.exe, ../shikari-src).
//
// An installed user has neither, so no wrong path is ever
// searched or reported for them. Lane B root cause: 62 of the
// 68 "missing" tools in the 0.135 lab bundle had binaries in
// shikari-src/bin (97 exe) that resolution never looked at.
func SrcBinDir() string {
	if root, ok := repoRoot(); ok {
		d := filepath.Join(root, "bin")
		if st, err := os.Stat(d); err == nil && st.IsDir() && d != BundledDir() {
			return d
		}
	}
	if exe, err := os.Executable(); err == nil {
		return srcBinFromExeDir(filepath.Dir(exe))
	}
	return ""
}

// srcBinFromExeDir is the exe-relative half of SrcBinDir:
// <exe-dir>/../shikari-src/bin AND <exe-dir>/../../shikari-src/bin
// (lane E, 19 Dec 2026: the shipped layout is
// <root>/shikari/dist/shikari.exe with the source tree at
// <root>/shikari-src -- one level further up than the sibling
// layout, so bxss/shodan/chaos in shikari-src/bin resolved as
// "missing binary" in the 122050 bundle while sitting on disk).
// Either candidate must carry a go.mod source-tree marker and a
// bin/ dir. Split out for tests.
func srcBinFromExeDir(exeDir string) string {
	for _, up := range []string{"..", filepath.Join("..", "..")} {
		cand := filepath.Join(exeDir, up, "shikari-src", "bin")
		if _, err := os.Stat(filepath.Join(filepath.Dir(cand), "go.mod")); err != nil {
			continue
		}
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			return filepath.Clean(cand)
		}
	}
	return ""
}

// parentBinFromExeDir returns <exe-dir>/../bin when it exists --
// the dist layout (<root>/shikari/dist/shikari.exe, bundled
// tools in <root>/shikari/bin). Lane E root cause: BundledDir
// only checked <exe-dir>/bin and <exe-dir>/tools, so the 30
// binaries in shikari/bin (chaos, github-subdomains, asnmap,
// uncover) were invisible to a dist binary whose compile-time
// repoRoot no longer existed. Split out for tests.
func parentBinFromExeDir(exeDir string) string {
	cand := filepath.Join(exeDir, "..", "bin")
	if st, err := os.Stat(cand); err == nil && st.IsDir() {
		return filepath.Clean(cand)
	}
	return ""
}

// ResolveCensus is the distinct-count reconciliation for the
// catalog on this machine: every catalog tool lands in exactly
// one bucket, so Installed + SrcOnly + Missing + LinuxOnly ==
// Total (253). LinuxOnly is counted first (a linux-only tool
// that also resolves natively, e.g. nmap.exe, stays in the
// linux-only bucket; Status reports that subset separately as
// NativeUnsupported).
type ResolveCensus struct {
	Total        int
	Installed    int // resolves via a shipped/PATH source
	SrcOnly      int // resolves only via SourceSrcBin (not shipped)
	Missing      int // supports this OS, resolves nowhere
	LinuxOnly    int // platforms exclude this OS
	SrcOnlyNames []string
	MissingNames []string
}

// CensusResolve counts the catalog by resolution bucket.
func CensusResolve() (ResolveCensus, error) {
	cat, err := DefaultCatalog()
	if err != nil {
		return ResolveCensus{}, err
	}
	c := ResolveCensus{Total: len(cat.Tools)}
	for i := range cat.Tools {
		t := &cat.Tools[i]
		if !t.SupportsCurrentOS() {
			c.LinuxOnly++
			continue
		}
		_, source, ok := Resolve(t.Binary)
		switch {
		case !ok:
			c.Missing++
			c.MissingNames = append(c.MissingNames, t.Name)
		case source == SourceSrcBin:
			c.SrcOnly++
			c.SrcOnlyNames = append(c.SrcOnlyNames, t.Name)
		default:
			c.Installed++
		}
	}
	return c, nil
}

// searchDir is one place Resolve looks, in order, with the label
// Resolve reports when the binary is found there.
type searchDir struct {
	dir   string
	label string
}

// searchDirs is the resolution order. The bundled dir is FIRST —
// that is the fresh-dir fix: a binary sitting in the bundled dir
// resolves with no PATH setup at all.
func searchDirs() []searchDir {
	dirs := []searchDir{{dir: BundledDir(), label: SourceBundled}}
	if os.Getenv(BundledDirEnv) != "" {
		// Test isolation override: hermetic resolution, no
		// home/exe/conventional-root leakage (a native
		// D:\tools\nmap must not make repair tests see a
		// manifest-missing tool as present).
		if d := os.Getenv("SHIKARI_TOOLS_DIR"); d != "" {
			dirs = append(dirs, searchDir{dir: d, label: SourceToolsDir})
		}
		return dirs
	}
	if d := os.Getenv("SHIKARI_TOOLS_DIR"); d != "" {
		dirs = append(dirs, searchDir{dir: d, label: SourceToolsDir})
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dirs = append(dirs,
			searchDir{dir: filepath.Join(home, "workspace", "bin"), label: SourceWorkspaceBin},
			searchDir{dir: filepath.Join(home, "bin"), label: SourceHomeBin},
		)
	}
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, searchDir{dir: filepath.Dir(exe), label: SourceExeDir})
		// Dist layout: bundled tools in the parent bin/
		// (lane E -- see parentBinFromExeDir).
		if d := parentBinFromExeDir(filepath.Dir(exe)); d != "" {
			dirs = append(dirs, searchDir{dir: d, label: SourceBundled})
		}
	}
	// Source-tree bin (lane B): only when the source tree is
	// really on this machine (SrcBinDir derivation); labelled
	// not-shipped so status/list never claim dist coverage.
	if d := SrcBinDir(); d != "" {
		dirs = append(dirs, searchDir{dir: d, label: SourceSrcBin})
	}
	// Discovery list only (Worker Q audit): a conventional
	// Windows tools root checked for existence by Resolve;
	// never a data/config path, harmless when absent.
	if runtime.GOOS == "windows" {
		dirs = append(dirs, searchDir{dir: `D:\tools`, label: `D:\tools`})
		// Native Windows nmap installs into its own subdir
		// (D:\tools\nmap\nmap.exe); without this the census
		// calls an installed nmap missing (lane A catalog truth).
		dirs = append(dirs, searchDir{dir: `D:\tools\nmap`, label: `D:\tools\nmap`})
	}
	return dirs
}

// ResolutionOrder returns the ordered list of directories Resolve
// searches (before the final PATH lookup), for tests and status
// output.
func ResolutionOrder() []string {
	dirs := searchDirs()
	out := make([]string, 0, len(dirs)+1)
	for _, d := range dirs {
		out = append(out, d.dir)
	}
	out = append(out, "$PATH")
	return out
}

// ResolutionOrderLabels returns the same order with the source
// label each directory reports as.
func ResolutionOrderLabels() []string {
	dirs := searchDirs()
	out := make([]string, 0, len(dirs)+1)
	for _, d := range dirs {
		out = append(out, d.label+" ("+d.dir+")")
	}
	out = append(out, "PATH ($PATH)")
	return out
}

// isExecutableBinary reports whether path is a runnable binary
// file (not a directory; executable bit on unix).
func isExecutableBinary(path string) bool {
	st, err := os.Stat(path)
	if err != nil || st.IsDir() || st.Size() == 0 {
		return false // zero-byte placeholder (adb/ghidra apt extract) is not installed
	}
	if runtime.GOOS == "windows" {
		return true
	}
	return st.Mode()&0o111 != 0
}

// isPEBinary reports whether the file at path starts with the MZ
// magic of a Windows PE executable. A Linux ELF (0x7f 'E' 'L' 'F')
// or a shell script (#!) is not a Windows binary, even when it sits
// in a tool dir next to a real .exe with the same name.
func isPEBinary(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [2]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return false
	}
	return magic[0] == 'M' && magic[1] == 'Z'
}

// Resolve finds a recon binary. name is a catalog tool name or a
// binary name (a catalog entry maps the former to its Binary).
// Search order: bundled dir FIRST, then $SHIKARI_TOOLS_DIR,
// ~/workspace/bin, ~/bin, the exe dir, then PATH. The second
// return is the source label (SourceBundled etc.); ok is false
// when the binary is nowhere.
//
// On Windows the .exe is checked FIRST, then the .bat/.cmd
// launchers pip installs write, then the bare name LAST — and a
// Windows binary (.exe or a bare name) must start with the MZ magic
// of a real PE. Audit P0: the bare name used to be checked first
// with no magic check, so a Linux ELF / shell script sitting next
// to the real .exe shadowed it.
func Resolve(name string) (path, source string, ok bool) {
	binary := catalogBinary(name)
	var candidates []string
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(binary), ".exe") {
		candidates = []string{binary + ".exe", binary + ".bat", binary + ".cmd", binary}
	} else {
		candidates = []string{binary}
		// Hunt-next5: apt renames testssl.sh to /usr/bin/testssl;
		// the catalog binary testssl.sh never resolves there, so
		// an installed testssl read as tool-missing in the lab
		// hunt. The bare name is a fallback only, .sh wins first.
		if binary == "testssl.sh" {
			candidates = append(candidates, "testssl")
		}
	}
	for _, d := range searchDirs() {
		if d.dir == "" {
			continue
		}
		for _, cand := range candidates {
			p := filepath.Join(d.dir, cand)
			if !isExecutableBinary(p) {
				continue
			}
			if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(cand), ".bat") && !strings.HasSuffix(strings.ToLower(cand), ".cmd") {
				// A Windows binary (.exe or a bare name) must be a
				// real PE; a Linux ELF or a shell script is not
				// runnable here, so keep searching.
				if !isPEBinary(p) {
					continue
				}
			}
			return p, d.label, true
		}
	}
	for _, cand := range candidates {
		if p, err := exec.LookPath(cand); err == nil {
			return p, SourcePATH, true
		}
	}
	return "", "", false
}

// MissingNote is the honest note for a tool that is nowhere: it
// names every place that was checked, so the fix is obvious.
func MissingNote() string {
	note := "binary not found (checked bundled dir " + BundledDir() +
		", PATH, $SHIKARI_TOOLS_DIR, ~/workspace/bin, ~/bin, next to the shikari binary"
	if d := SrcBinDir(); d != "" {
		note += ", source-tree bin " + d
	}
	return note + "); step skipped, nothing faked"
}

// MissingNoteFor is MissingNote plus the exact next step for a
// catalogued tool: the install command, or the linux-only/WSL
// guidance when no install can satisfy it on this OS. A missing
// tool must never be a dead-end message (wave-2 Worker S).
func MissingNoteFor(name string) string {
	note := MissingNote()
	cat, err := DefaultCatalog()
	if err != nil {
		return note
	}
	entry := cat.Lookup(name)
	if entry == nil {
		return note + "; " + name + " is not in the catalog — see `shikari tools list`"
	}
	if !entry.SupportsCurrentOS() {
		return note + "; " + entry.PlatformReason(runtime.GOOS) + " — " + WSLWarning()
	}
	return note + "; install it with: shikari tools install " + entry.Name
}
