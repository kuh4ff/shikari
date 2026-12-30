package tools

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"shikari/core/procguard"
)

// MinFreeBytes is the free-space floor when the install size is
// UNKNOWN (no estimate) and for go-source builds, whose build
// cache is far larger than the tool estimate. NEXT24: it is no
// longer the blanket floor for every install -- a ~45 MB subset
// on a 171 MB-free filesystem was refused live (NEXT23) even
// though it fit with headroom. Known-estimate installs use
// RequiredFreeBytes (estimate + safety margin) instead.
const MinFreeBytes = 500 * 1024 * 1024

// InstallSafetyMarginBytes is the headroom that must REMAIN free
// after a known-estimate install lands: extraction temp files,
// the manifest, and the hunt bundle that follows. The margin is
// what keeps a tight disk from grinding to zero tool by tool --
// when free space drops below estimate+margin the next install
// refuses by name and the disk-full abort fires (no grind).
const InstallSafetyMarginBytes = 64 * 1024 * 1024

// RequiredFreeBytes is the free space one install of estBytes
// needs before it starts: the estimate plus a safety margin of
// max(InstallSafetyMarginBytes, estBytes) -- extraction roughly
// doubles a download, so big tools carry a proportional margin.
// An unknown estimate (<=0) keeps the old MinFreeBytes floor:
// no estimate, no relaxation.
func RequiredFreeBytes(estBytes int64) uint64 {
	if estBytes <= 0 {
		return MinFreeBytes
	}
	margin := estBytes
	if margin < InstallSafetyMarginBytes {
		margin = InstallSafetyMarginBytes
	}
	return uint64(estBytes + margin)
}

// InstallFailNextStep is the exact next step printed/shown when
// an install fails, so the wajah is never journal-only (NEXT23
// human lane: subset Yes failed on the disk guard, live screen
// showed nothing). Space failures name the space fix first;
// every failure ends with the one retry command for exactly the
// failed tool(s). Downloads resume from .part, so retry is cheap.
func InstallFailNextStep(names []string, detail string) string {
	retry := "shikari tools install " + strings.Join(names, ",") + " --yes"
	if IsSpaceErr(fmt.Errorf("%s", detail)) {
		return "next: free disk/quota space ya SHIKARI_TOOLS_BUNDLED_DIR roomier disk par rakho, phir `" + retry + "` (download .part se resume hoga); hunt degraded named-skip ke saath chal raha hai"
	}
	return "next: `" + retry + "` dobara chalao (download .part se resume hoga); hunt degraded named-skip ke saath chal raha hai"
}

// Per-method install caps. The old single 3-minute cap killed
// legitimate cold-cache `go install` builds (proven 5 Dec 2026:
// nosqli needed >180s cold vs 50s warm and died at the cap with
// an empty stderr tail; afrog needed 178s even warm, so cold it
// necessarily tripped; cloudfox `go install` was seen running
// 7+ minutes). goInstallTimeout is therefore 15 minutes: more
// than twice the worst legitimate build observed, still bounded
// so a hung install cannot eat a whole repair pass. No such
// evidence exists for pip / github-release installs, so those
// keep the 3-minute fail-fast cap: a slower one fails, is
// recorded, and is retried on the next pass.
const (
	goInstallTimeout     = 15 * time.Minute
	pipInstallTimeout    = 3 * time.Minute
	githubReleaseTimeout = 3 * time.Minute
	// installTimeout is the upper bound for methods with no
	// cap of their own (apt); the repair pass bounds one
	// reinstall by installTimeoutForMethod and its remaining
	// budget, whichever is sooner (repair.go).
	installTimeout = goInstallTimeout
)

// installTimeoutForMethod is the per-install cap for one
// method: the same caps the method installers enforce on
// themselves, so the repair pass never grants a pip or
// github-release reinstall the go cap (or vice versa). Apt has
// no cap of its own in installApt, so it gets the upper bound:
// the repair-pass context is its only deadline there.
func installTimeoutForMethod(method string) time.Duration {
	switch method {
	case "go":
		return goInstallTimeout
	case "pip":
		return pipInstallTimeout
	case "github-release":
		return githubReleaseTimeout
	case "git", "npm":
		return gitInstallTimeout
	default:
		return installTimeout
	}
}

// InstallResult is one Install outcome.
type InstallResult struct {
	Name   string // catalog tool name
	Method string
	Path   string // installed binary path ("" for apt: system-wide)
	Status string // "installed" or "already installed"
	Note   string // e.g. "no checksums file published — unverified"
	// Debs is apt-persistent only: the cached .debs backing this
	// install, recorded into the manifest for repair.
	Debs []DebInfo
}

// checkFreeBytes refuses when free is below the unknown-size
// floor, naming the free-space number. The refusal wording keeps
// the "refusing install: only ... free in the bundled dir" shape
// IsDiskFullError/classifySpaceErr match on -- that match is what
// turns a space refusal into the named disk-full abort instead
// of a tool-by-tool grind.
func checkFreeBytes(free uint64) error {
	return checkFreeBytesNeed(free, MinFreeBytes, 0)
}

// checkFreeBytesFor is checkFreeBytes for a known estimate.
func checkFreeBytesFor(free uint64, estBytes int64) error {
	return checkFreeBytesNeed(free, RequiredFreeBytes(estBytes), estBytes)
}

func checkFreeBytesNeed(free, need uint64, estBytes int64) error {
	if free < need {
		if estBytes > 0 {
			return fmt.Errorf("refusing install: only %d MB free in the bundled dir's filesystem (need >= %d MB for ~%d MB estimate + safety margin; free space ya SHIKARI_TOOLS_BUNDLED_DIR roomier disk par rakho)", free/(1024*1024), need/(1024*1024), estBytes/(1024*1024))
		}
		return fmt.Errorf("refusing install: only %d MB free in the bundled dir's filesystem (need >= %d MB)", free/(1024*1024), need/(1024*1024))
	}
	return nil
}

// CheckDisk requires >= MinFreeBytes free in the bundled dir's
// filesystem (unknown-size installs, go-source builds, WSL pack
// fallback). The bundled dir is created first so the check runs
// against the real target filesystem.
func CheckDisk() (uint64, error) {
	return checkDiskNeed(MinFreeBytes, 0)
}

// CheckDiskFor is CheckDisk for one tool with a known size
// estimate: free must cover estimate + safety margin
// (RequiredFreeBytes), not a blanket 500 MB. A small subset on a
// small-but-sufficient disk installs; a plan that would grind
// the disk to zero still refuses by name before downloading.
func CheckDiskFor(estBytes int64) (uint64, error) {
	return checkDiskNeed(RequiredFreeBytes(estBytes), estBytes)
}

func checkDiskNeed(need uint64, estBytes int64) (uint64, error) {
	dir := BundledDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return 0, fmt.Errorf("cannot create bundled dir %s: %w", dir, err)
	}
	free, err := diskFreeBytes(dir)
	if err != nil {
		return 0, fmt.Errorf("disk-space check failed for %s: %w", dir, err)
	}
	if err := checkFreeBytesNeed(free, need, estBytes); err != nil {
		return free, err
	}
	return free, nil
}

// runInstallCmd runs cmd capturing its combined output to a
// temp file in the bundled dir, NOT to a pipe. With a pipe
// (CombinedOutput / Stderr=&bytes.Buffer) exec spawns a copying
// goroutine and cmd.Wait cannot return until every process
// holding the pipe write-end exits — when the context kills
// `go install`, its compiler/linker grandchildren inherit the
// pipe and keep Wait blocked long past the timeout (the afrog
// 600s-silence mechanism, 5 Dec 2026; orphaned gobuild-* work
// dirs were the corroboration). A regular file has no copying
// goroutine: Wait returns when the direct child dies, whoever
// else still holds the file. WaitDelay is a backstop for the
// pipe fallback (temp file unavailable) so a grandchild holding
// the pipe can stall the return by at most that long.
// Callers must not set cmd.Stdout/Stderr themselves.
func runInstallCmd(cmd *exec.Cmd) ([]byte, error) {
	return runInstallCmdLabel(cmd, "")
}

// runInstallCmdLabel is runInstallCmd with a progress label:
// a heartbeat line every installHeartbeatInterval so a long
// pip/go child never reads as a blank hang (NEXT32).
func runInstallCmdLabel(cmd *exec.Cmd, label string) ([]byte, error) {
	stop := startInstallHeartbeat(label)
	defer stop()
	cmd.WaitDelay = 10 * time.Second
	if err := os.MkdirAll(BundledDir(), 0o755); err == nil {
		if f, err := os.CreateTemp(BundledDir(), "shikari-install-out-*"); err == nil {
			defer os.Remove(f.Name())
			defer f.Close()
			cmd.Stdout = f
			cmd.Stderr = f
			runErr := procguard.RunContext(cmd) // Lane C tree lifetime
			if _, err := f.Seek(0, io.SeekStart); err == nil {
				out, _ := io.ReadAll(f)
				return out, runErr
			}
			return nil, runErr
		}
	}
	return procguard.CombinedOutput(cmd) // Lane C tree lifetime
}

// runCmd runs a command with a timeout, returning its combined
// output. On failure the error carries the output tail; a
// context timeout is named as a timeout, not a bare
// "exit status 1" with an empty tail.
func runCmd(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, error) {
	return runCmdLabel(ctx, dir, env, "", name, args...)
}

// runCmdLabel is runCmd with a progress label + named-failure
// rendering (NEXT32): heartbeat while the child runs, and on
// failure a named reason + bounded redacted stderr tail +
// resume next step, never a bare exit status.
func runCmdLabel(ctx context.Context, dir string, env []string, label string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	// NEXT32: every install child (go/pip/git/npm) gets the
	// normalised proxy/CA env, whichever case/alias the user
	// exported. Values pass through, never logged.
	if env != nil {
		cmd.Env = InstallChildEnv(env)
	} else {
		cmd.Env = InstallChildEnv(os.Environ())
	}
	out, err := runInstallCmdLabel(cmd, label)
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return out, fmt.Errorf("%s %s timed out: %w\n%s", name, strings.Join(args, " "), ctx.Err(), childFailureText(label, out, err))
		}
		return out, fmt.Errorf("%s %s failed: %w\n%s", name, strings.Join(args, " "), err, childFailureText(label, out, err))
	}
	return out, nil
}

// tailString returns the last max bytes of s (whole lines where
// possible), for error messages.
func tailString(s string, max int) string {
	s = strings.TrimRight(s, "\n")
	if len(s) <= max {
		return s
	}
	t := s[len(s)-max:]
	if i := strings.Index(t, "\n"); i >= 0 {
		t = t[i+1:]
	}
	return "…(truncated)…\n" + t
}

// findGo locates a go toolchain: ~/workspace/go/bin/go first
// (this VM's install), then PATH. On Windows also the default
// install locations (C:\Program Files\Go\bin\go.exe, C:\Go\bin\go.exe)
// — the laptop toolchain lives there and may not be on PATH.
func findGo() (string, error) {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		p := filepath.Join(home, "workspace", "go", "bin", "go")
		if isExecutableBinary(p) {
			return p, nil
		}
	}
	if runtime.GOOS == "windows" {
		for _, p := range []string{
			`C:\Program Files\Go\bin\go.exe`,
			`C:\Go\bin\go.exe`,
		} {
			if isExecutableBinary(p) {
				return p, nil
			}
		}
	}
	if p, err := exec.LookPath("go"); err == nil {
		return p, nil
	}
	// A previously consented per-user bootstrap toolchain
	// (go_bootstrap.go) counts as found: consent was given when
	// it was downloaded, reusing it downloads nothing.
	if bundledGoReady() {
		return bundledGoBin(), nil
	}
	if runtime.GOOS == "windows" {
		return "", fmt.Errorf("go toolchain not found (checked C:\\Program Files\\Go\\bin\\go.exe, C:\\Go\\bin\\go.exe and PATH) — install Go from https://go.dev/dl/ and reopen the terminal, then retry: shikari tools install <name>")
	}
	return "", fmt.Errorf("go toolchain not found (checked ~/workspace/go/bin/go and PATH) — install Go from https://go.dev/dl/ or your package manager, then retry: shikari tools install <name>")
}

// Portable 64-bit mingw wiring for `go install` (Windows).
//
// CGO tools (afrog: mattn/go-sqlite3, jsluice:
// smacker/go-tree-sitter, jsleak: gijsbers/go-pcre) need a
// 64-bit C compiler. The laptop's PATH gcc is 32-bit MinGW
// (C:\MinGW, `gcc -dumpmachine` = mingw32), which cannot build
// them: afrog silently degraded to a CGO_ENABLED=0 stub binary
// and jsluice/jsleak could not build at all until a portable
// Winlibs GCC 15.3.0 was placed at
// D:\tools\mingw64-winlibs153 (15 Dec 2026) and the three were
// built by hand with its bin prepended to PATH. Without this
// wiring the next `tools install afrog` would regress to the
// stub. So: when the compiler `go install` would use is not a
// verified x86_64-w64-mingw32 gcc, look for a portable one and
// wire it into the CHILD env only (PATH prepend + CC/CXX) --
// the system PATH is never touched. A verified 64-bit PATH gcc
// or CC is respected as-is. When no portable compiler exists
// the env is returned unchanged and the existing
// CGO_ENABLED=0 retry in installGo still saves non-CGO tools.
//
// $SHIKARI_MINGW64_BIN overrides/adds a candidate bin dir (the
// known location is version-named and will rot); candidates
// are only ever used after `gcc -dumpmachine` proves
// x86_64-w64-mingw32, so a stale or wrong-arch dir is inert.
//
// jsleak additionally needs libpcre via pkg-config
// (gijsbers/go-pcre: `#cgo pkg-config: libpcre`). When the
// portable PCRE prefix exists (or $SHIKARI_PCRE_PKGCONFIG_DIR
// points at a dir holding libpcre.pc), PKG_CONFIG /
// PKG_CONFIG_PATH are wired for jsleak only; absent prefix =
// env unchanged for those keys, no hard failure.
const (
	mingwBinEnv       = "SHIKARI_MINGW64_BIN"
	pcrePkgConfigEnv  = "SHIKARI_PCRE_PKGCONFIG_DIR"
	mingw64Target     = "x86_64-w64-mingw32"
	portablePcrePcDir = `D:\tools\pcre-8.45-winlibs153\lib\pkgconfig`
)

// portableMingwBins are the known portable 64-bit mingw bin
// dirs, in preference order. Each is verified by dumpmachine
// before use; listing a dir that does not exist is harmless.
var portableMingwBins = []string{
	`D:\tools\mingw64-winlibs153\mingw64\bin`,
	`C:\msys64\mingw64\bin`,
}

// compilerProbe is the testable seam for goInstallEnv: tests
// inject fake dirs, a fake dumpmachine and goos=windows.
type compilerProbe struct {
	goos             string
	exists           func(string) bool
	dumpMachine      func(string) string
	portableBins     []string
	pcrePkgConfigDir string
}

func defaultCompilerProbe() compilerProbe {
	return compilerProbe{
		goos: runtime.GOOS,
		exists: func(path string) bool {
			st, err := os.Stat(path)
			return err == nil && !st.IsDir()
		},
		dumpMachine:      gccDumpMachine,
		portableBins:     portableMingwBins,
		pcrePkgConfigDir: portablePcrePcDir,
	}
}

// gccDumpMachine returns `gcc -dumpmachine` output (trimmed),
// or "" on any failure. Bounded: a hung compiler probe must
// not stall an install.
func gccDumpMachine(gcc string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, gcc, "-dumpmachine")
	cmd.WaitDelay = 2 * time.Second
	out, err := procguard.Output(cmd)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (p compilerProbe) is64BitMingw(gcc string) bool {
	return gcc != "" && strings.TrimSpace(p.dumpMachine(gcc)) == mingw64Target
}

// envValue reads key from an env slice, case-insensitively
// (Windows env keys are case-insensitive; PATH may arrive as
// Path). The last occurrence wins, matching exec dedup.
func envValue(env []string, key string) (string, bool) {
	val, ok := "", false
	for _, e := range env {
		if k, v, found := strings.Cut(e, "="); found && strings.EqualFold(k, key) {
			val, ok = v, true
		}
	}
	return val, ok
}

// setEnvValue sets key=value in an env slice, replacing any
// existing occurrences (keeping the first one's key spelling)
// instead of appending a duplicate whose winner depends on
// exec dedup order.
func setEnvValue(env []string, key, value string) []string {
	out := env[:0]
	done := false
	for _, e := range env {
		if k, _, found := strings.Cut(e, "="); found && strings.EqualFold(k, key) {
			if !done {
				out = append(out, k+"="+value)
				done = true
			}
			continue
		}
		out = append(out, e)
	}
	if !done {
		out = append(out, key+"="+value)
	}
	return out
}

func unsetEnvValue(env []string, key string) []string {
	out := env[:0]
	for _, e := range env {
		if k, _, found := strings.Cut(e, "="); found && strings.EqualFold(k, key) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// findOnPathEnv finds name in a Windows PATH value (';'
// separated), returning the full path and its dir.
func (p compilerProbe) findOnPathEnv(pathVal, name string) (string, string) {
	for _, dir := range strings.Split(pathVal, ";") {
		dir = strings.Trim(strings.TrimSpace(dir), `"`)
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, name)
		if p.exists(cand) {
			return cand, dir
		}
	}
	return "", ""
}

// goInstallEnv returns the child env for `go install` of
// toolName: env unchanged unless a portable 64-bit mingw must
// be wired in (see the wiring note above). Non-Windows is
// always unchanged: the portable locations and the 32-bit PATH
// gcc are a Windows-laptop shape, and a native gcc needs no
// help.
func (p compilerProbe) goInstallEnv(env []string, toolName string) []string {
	if p.goos != "windows" {
		return env
	}
	out := append([]string(nil), env...)
	// An explicitly configured, verified 64-bit CC wins.
	if cc, ok := envValue(out, "CC"); ok && cc != "" && p.is64BitMingw(cc) {
		return p.withPcrePkgConfig(out, toolName, filepath.Dir(cc))
	}
	pathVal, _ := envValue(out, "PATH")
	if gcc, dir := p.findOnPathEnv(pathVal, "gcc.exe"); gcc != "" && p.is64BitMingw(gcc) {
		// PATH already resolves a 64-bit gcc first: leave
		// PATH/CC/CXX exactly as the user has them.
		return p.withPcrePkgConfig(out, toolName, dir)
	}
	bins := p.portableBins
	if override, ok := envValue(out, mingwBinEnv); ok && override != "" {
		bins = append([]string{override}, bins...)
	}
	for _, bin := range bins {
		gcc := filepath.Join(bin, "gcc.exe")
		if !p.exists(gcc) || !p.is64BitMingw(gcc) {
			continue
		}
		if pathVal == "" {
			out = setEnvValue(out, "PATH", bin)
		} else if first, _, _ := strings.Cut(pathVal, ";"); !strings.EqualFold(strings.Trim(first, `"`), bin) {
			out = setEnvValue(out, "PATH", bin+";"+pathVal)
		}
		out = setEnvValue(out, "CC", gcc)
		if gxx := filepath.Join(bin, "g++.exe"); p.exists(gxx) {
			out = setEnvValue(out, "CXX", gxx)
		} else {
			// No portable g++: drop any inherited (32-bit)
			// CXX so go finds g++ via the prepended PATH.
			out = unsetEnvValue(out, "CXX")
		}
		if _, ok := envValue(out, "CGO_ENABLED"); !ok {
			// Explicit, so a CGO tool can never silently
			// degrade to a stub; an explicit user value
			// (including 0) is respected, and installGo's
			// CGO_ENABLED=0 retry still overrides this.
			out = setEnvValue(out, "CGO_ENABLED", "1")
		}
		return p.withPcrePkgConfig(out, toolName, bin)
	}
	// No portable 64-bit compiler: preserve current behaviour
	// exactly (the CGO_ENABLED=0 retry covers non-CGO tools).
	return env
}

// withPcrePkgConfig wires PKG_CONFIG / PKG_CONFIG_PATH for
// jsleak when a libpcre.pc prefix exists. compilerBin is the
// bin dir of the compiler in use, where pkgconf/pkg-config is
// looked for. Existing user values are kept (PKG_CONFIG_PATH
// gains the prefix at the front rather than being replaced).
func (p compilerProbe) withPcrePkgConfig(env []string, toolName, compilerBin string) []string {
	if toolName != "jsleak" {
		return env
	}
	dir := p.pcrePkgConfigDir
	if override, ok := envValue(env, pcrePkgConfigEnv); ok && override != "" {
		dir = override
	}
	if dir == "" || !p.exists(filepath.Join(dir, "libpcre.pc")) {
		return env
	}
	if cur, ok := envValue(env, "PKG_CONFIG_PATH"); !ok || cur == "" {
		env = setEnvValue(env, "PKG_CONFIG_PATH", dir)
	} else {
		present := false
		for _, e := range strings.Split(cur, ";") {
			if strings.EqualFold(strings.Trim(e, `"`), dir) {
				present = true
			}
		}
		if !present {
			env = setEnvValue(env, "PKG_CONFIG_PATH", dir+";"+cur)
		}
	}
	if _, ok := envValue(env, "PKG_CONFIG"); !ok && compilerBin != "" && compilerBin != "." {
		for _, name := range []string{"pkgconf.exe", "pkg-config.exe"} {
			if cand := filepath.Join(compilerBin, name); p.exists(cand) {
				env = setEnvValue(env, "PKG_CONFIG", cand)
				break
			}
		}
	}
	return env
}

// buildGoInstall builds the `go install` command for a go-method
// entry: GOBIN is forced to the bundled dir so the binary lands
// where Resolve looks first, and the env carries the portable
// 64-bit mingw wiring when the PATH compiler cannot build CGO
// tools (see goInstallEnv). Exported for tests.
func buildGoInstall(ctx context.Context, goBin, pkg, gobin, toolName string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, goBin, "install", pkg)
	cmd.Env = append(InstallChildEnv(defaultCompilerProbe().goInstallEnv(os.Environ(), toolName)), "GOBIN="+gobin)
	return cmd
}

// Install installs one catalog tool by name (tool name or binary
// name). It is idempotent: a tool that already resolves AND
// verifies reports "already installed" and downloads nothing.
// Before any download it requires free space >= estimate +
// safety margin (RequiredFreeBytes; 500 MB floor only when the
// size is unknown or a go-source build cache is in play). Apt installs
// are persistent (plan/71: download + extract into the home
// dir) — nothing is ever installed into the system. A
// successful install is recorded in the manifest
// (tools/installed.json); a manifest-write failure is reported
// in the result note, never a silent gap and never a failed
// install.
func Install(name string) (*InstallResult, error) {
	return InstallContext(context.Background(), name)
}

// InstallContext is Install with a caller-supplied context: the
// context bounds the install (Repair passes the remaining pass
// budget so a slow install can never overrun the pass; the
// per-install cap in the method installers still applies).
func InstallContext(ctx context.Context, name string) (*InstallResult, error) {
	cat, err := DefaultCatalog()
	if err != nil {
		return nil, fmt.Errorf("install %q: %w", name, err)
	}
	entry := cat.Lookup(name)
	if entry == nil {
		return nil, fmt.Errorf("install %q: no such tool in the catalog (%s) — never installs a tool whose catalog entry is missing", name, CatalogPath())
	}
	// Platform gate (plan/81 + lane F): a Linux-only entry can
	// never install NATIVELY on Windows, but with a WSL distro
	// it installs INSIDE the guest (apt/go/pip pack installer,
	// tools/wsl_install.go) - the old blanket refusal was the
	// root cause of 125 apt-pending tools on a machine whose
	// WSL already worked. Without WSL, refuse with the guided
	// setup route instead of a manual apt command.
	if !entry.SupportsCurrentOS() {
		if runtime.GOOS == "windows" {
			// Opt-out for tests/CI and users who never want an
			// implicit guest install: refuse fast with the
			// guided route, never touch the guest. Without
			// this seam the platform test triggered a real
			// apt install inside WSL (213s, suite red,
			// 19 Dec 2026). An explicit `tools install
			// wsl:<pack>` / setup approval still installs.
			if os.Getenv("SHIKARI_DISABLE_WSL_INSTALL") == "1" {
				return nil, fmt.Errorf("install %q: %s - implicit WSL install disabled (SHIKARI_DISABLE_WSL_INSTALL=1); run `shikari setup --only wsl` or `shikari tools install wsl:%s` explicitly", entry.Name, entry.PlatformReason(runtime.GOOS), entry.Name)
			}
			if _, ok := WSLAvailableRetry(); ok {
				return InstallWSLTool(ctx, entry)
			}
			return nil, fmt.Errorf("install %q: %s - %s; run `shikari setup --only wsl` for the guided WSL + tool-pack install", entry.Name, entry.PlatformReason(runtime.GOOS), WSLWarning())
		}
		return nil, fmt.Errorf("install %q: %s", entry.Name, entry.PlatformReason(runtime.GOOS))
	}
	// Idempotent: already there and RUNS → installed, wherever it
	// lives. A working system binary (/usr/bin/curl, git, dig on a
	// fresh Ubuntu) counts as installed (audit 24 Dec 2026): the
	// old persistent-path-only rule re-downloaded the full apt
	// closure for tools that already worked, and reported
	// install-failed when that download failed. Persistence is
	// still tracked honestly: the note names a non-persistent
	// system copy, the manifest records Persistent=false, and
	// repair reinstalls into the persistent layout if the system
	// copy disappears. A resolving binary that FAILS Verify still
	// falls through to a real install.
	if p, src, ok := Resolve(entry.Binary); ok {
		if good, _ := Verify(entry.Binary); good {
			note := ""
			if !isPersistentPath(p) {
				note = "working system binary at " + p + " (via " + src + ") counted as installed; not in SHIKARI's persistent layout — if it disappears, `shikari tools repair` reinstalls it there"
			}
			res := &InstallResult{Name: entry.Name, Method: entry.Method, Path: p, Status: "already installed", Note: note}
			// NEXT32 reconcile: present+verified but
			// unregistered must self-heal here, not stay
			// invisible in installed.json (Lane B httpx/
			// interactsh-client). Registration is atomic
			// per tool, right at the verified outcome.
			if m, mok, merr := LoadManifest(); merr == nil && (!mok || m.ByName(entry.Name) == nil) {
				_ = RecordInstallState(entry.Name, "installed", res.Status+" at "+res.Path, "")
				if rerr := RecordInstall(res, entry); rerr != nil {
					if res.Note != "" {
						res.Note += "; "
					}
					res.Note += "manifest reconcile failed: " + truncateErr(rerr)
				} else {
					if res.Note != "" {
						res.Note += "; "
					}
					res.Note += "registered in installed.json (was present-but-unregistered)"
				}
			}
			_ = RecordInstallState(entry.Name, "installed", "already installed at "+p, "")
			return res, nil
		}
	}
	// NEXT32: name what will download before it starts, on
	// every route (direct `tools install <name>` included).
	src := entry.Package
	if entry.Repo != "" {
		src = entry.Repo
	}
	downloadProgressf("install %s (%s): %s -> %s (~%s est)", entry.Name, entry.Method, src, BundledDir(), HumanBytes(EstimateInstallBytes(entry.Name, entry.Method)))
	// NEXT33: persist partial BEFORE downloading so a human
	// interrupt (Ctrl-C) leaves a named partial + resume line
	// in `tools status`, not an unnamed .part.
	_ = RecordInstallStarted(entry.Name)
	var res *InstallResult
	switch entry.Method {
	case "go":
		// fix1628, generalized: every go-method tool with a
		// pinned prebuilt asset (70 distinct: core six + 47
		// upstream linux/amd64 pins + 17 gohost pins) installs prebuilt-first (pinned
		// upstream release asset, SHA-256 verified, no Go
		// toolchain needed); `go install` is only the fallback
		// when Go is present. See core_prebuilt.go. Go-method
		// tools without a pin keep the plain go-install route.
		if IsPrebuiltTool(entry.Name) {
			res, err = installPrebuiltTool(ctx, entry)
		} else {
			res, err = installGo(ctx, entry)
		}
	case "github-release":
		res, err = installGithubRelease(ctx, entry)
	case "apt":
		res, err = installApt(ctx, entry)
	case "pip":
		res, err = installPip(ctx, entry)
	case "git":
		res, err = installGit(ctx, entry)
	case "npm":
		res, err = installNpm(ctx, entry)
	default:
		err = fmt.Errorf("install %q: unknown method %q", entry.Name, entry.Method)
	}
	if err != nil {
		// NEXT35: persist the real outcome. Before, a direct
		// install failure left the generic NEXT33 "started"
		// partial entry forever (RecordInstallFailed had no
		// caller): tools status showed partial with a stale
		// empty part_path and no wajah, even though the
		// download had finished failing and a resumable
		// .part was on disk. Now: partial + real reason +
		// .part path when one exists, failed otherwise.
		_ = RecordInstallFailed(entry.Name, err)
		return nil, err
	}
	// Record the install for auto-repair. Best-effort: a
	// manifest failure must not fail an install that worked,
	// but it must not be silent either.
	_ = RecordInstallState(entry.Name, "installed", res.Status+" at "+res.Path, "")
	if rerr := RecordInstall(res, entry); rerr != nil {
		if res.Note != "" {
			res.Note += "; "
		}
		res.Note += "manifest record failed: " + truncateErr(rerr)
	}
	return res, nil
}

// installGo runs `go install <package>` with GOBIN=bundled dir.
func installGo(ctx context.Context, entry *Tool) (*InstallResult, error) {
	// Go-source builds keep the 500 MB floor on purpose: the
	// build cache + GOTMPDIR dwarf the ~15 MB tool estimate, so
	// estimate+margin would wave through builds that then die
	// mid-compile on a tight disk. Prebuilt go tools (the
	// majority) take the estimate-aware path in core_prebuilt.go.
	if _, err := CheckDisk(); err != nil {
		return nil, err
	}
	// System Go when present; else the consented per-user Go
	// bootstrap (go_bootstrap.go) — the route for tools that
	// can never be hosted prebuilts (no LICENSE, CGO,
	// govulncheck) and for any go tool without a pin.
	goBin, bootstrapped, goNote, err := ensureGo(ctx, entry.Name)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, goInstallTimeout)
	defer cancel()
	// Go puts its $WORK dir under os.TempDir() by default — on
	// this VM /tmp is a tiny tmpfs and a big `go install` dies
	// with "no space left on device". Point it at the bundled
	// dir's filesystem (same one CheckDisk measured) instead.
	workDir, err := os.MkdirTemp(BundledDir(), "gobuild-*")
	if err != nil {
		return nil, fmt.Errorf("install %s: cannot make go work dir: %w", entry.Name, err)
	}
	defer os.RemoveAll(workDir)
	// Run the install, retrying once with CGO_ENABLED=0 when the
	// failure is a cgo/gcc problem. buildGoInstall already wires
	// a portable 64-bit mingw into the child env when one exists
	// (goInstallEnv), so CGO tools build properly; the retry is
	// for when none does: a 32-bit-only gcc cannot build a
	// 64-bit cgo binary ("cc1.exe: sorry, unimplemented: 64-bit
	// mode not compiled in" — the laptop's MinGW, plan/84 Batch
	// C), and nuclei-class tools build fine without cgo, so the
	// retry saves the install instead of failing it.
	runGoInstall := func(cgo0 bool) (string, error) {
		c := buildGoInstall(ctx, goBin, entry.Package, BundledDir(), entry.Name)
		c.Env = append(c.Env, "GOTMPDIR="+workDir)
		if bootstrapped {
			// Pinned toolchain only: no surprise toolchain
			// auto-download / version drift mid-install.
			c.Env = append(c.Env, "GOTOOLCHAIN=local")
		}
		if cgo0 {
			c.Env = append(c.Env, "CGO_ENABLED=0")
		}
		// Output to a temp file, never a pipe: a killed
		// `go install` leaves compiler grandchildren holding
		// a pipe open and Wait blocked past the timeout
		// (see runInstallCmd).
		out, err := runInstallCmdLabel(c, "install "+entry.Name+" (go install)")
		if err != nil {
			return string(out), err
		}
		return "", nil
	}
	downloadProgressf("install %s (go): building %s into %s ...", entry.Name, entry.Package, BundledDir())
	stderrStr, err := runGoInstall(false)
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			// Name the timeout: the ctx kill used to surface
			// on Windows as a bare "exit status 1" with an
			// empty stderr tail, indistinguishable from a
			// build failure. No CGO retry: the context is
			// already expired, it could only fail instantly.
			return nil, fmt.Errorf("install %s: go install %s timed out (cap %s, sooner under a repair-pass budget): %w\n%s", entry.Name, entry.Package, goInstallTimeout, ctx.Err(), tailString(stderrStr, 2048))
		}
		lower := strings.ToLower(stderrStr)
		if strings.Contains(lower, "cgo") || strings.Contains(lower, "cc1.exe") || strings.Contains(lower, "64-bit mode") || strings.Contains(lower, "\"gcc\"") || strings.Contains(lower, "\"cc\"") {
			if stderrStr2, err2 := runGoInstall(true); err2 != nil {
				// jsluice-class: CGO is mandatory (tree-sitter),
				// so the retry cannot save it and a Go
				// bootstrap alone is not enough — name the
				// missing C compiler instead of a bare tail.
				hint := ""
				if entry.Name == "jsluice" {
					hint = "\njsluice needs CGO (tree-sitter): a system C compiler (gcc/clang; 64-bit mingw on Windows) is a named prerequisite on top of Go — SHIKARI never runs sudo to install one"
				}
				return nil, fmt.Errorf("install %s: go install %s failed (and the CGO_ENABLED=0 retry failed): %w\n%s%s", entry.Name, entry.Package, err2, tailString(stderrStr2, 2048), hint)
			}
		} else {
			return nil, fmt.Errorf("install %s: go install %s failed: %w\n%s", entry.Name, entry.Package, err, tailString(stderrStr, 2048))
		}
	}
	p, _, ok := Resolve(entry.Binary)
	if !ok {
		// go names the binary after the package directory, which
		// can differ from the catalog binary in case (Gxss ->
		// gxss) or by a /vN major-version suffix. Rename the
		// produced file in the bundled dir to the catalog name
		// instead of reporting a successful install as missing.
		if renamed, rerr := renameProducedBinary(entry); rerr == nil && renamed != "" {
			p, _, ok = Resolve(entry.Binary)
		}
	}
	if !ok {
		return nil, fmt.Errorf("install %s: go install reported success but %q is not resolvable afterwards (looked in %s) — check the catalog package/binary pair", entry.Name, entry.Binary, BundledDir())
	}
	// Provision data deps BEFORE Verify: webanalyze verification
	// capability-checks technologies.json (lane FLOW-ARGV).
	if err := provisionToolData(ctx, entry, p); err != nil {
		return nil, err
	}
	if good, ver := Verify(entry.Binary); !good {
		return nil, fmt.Errorf("install %s: installed to %s but verification failed (no --version/--help output)", entry.Name, p)
	} else {
		_ = ver
	}
	return &InstallResult{Name: entry.Name, Method: entry.Method, Path: p, Status: "installed", Note: goNote}, nil
}

// takeoverDataFiles: go install ships the binary but NOT the
// fingerprint data file beside it; without it SubOver/subzy
// silently check nothing. Provision from upstream repo root
// (download-on-install, validated non-empty JSON array).
var takeoverDataFiles = map[string]struct{ File, URL string }{
	"SubOver": {"providers.json", "https://raw.githubusercontent.com/Ice3man543/SubOver/master/providers.json"},
}

// takeoverDataBaseURL overrides the fetch base in tests.
var takeoverDataBaseURL = ""

func provisionTakeoverData(ctx context.Context, entry *Tool) error {
	spec, ok := takeoverDataFiles[entry.Name]
	if !ok {
		return nil
	}
	url := spec.URL
	if takeoverDataBaseURL != "" {
		url = takeoverDataBaseURL + "/" + spec.File
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	client, cerr := downloadHTTPClient(30 * time.Second)
	if cerr != nil {
		return fmt.Errorf("install %s: fingerprint %s download failed: %w", entry.Name, spec.File, cerr)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("install %s: fingerprint %s download failed: %s", entry.Name, spec.File, RedactProxySecrets(err.Error()))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("install %s: fingerprint %s download HTTP %d", entry.Name, spec.File, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 5<<20))
	if err != nil {
		return err
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(data, &arr); err != nil || len(arr) == 0 {
		return fmt.Errorf("install %s: fingerprint %s is not a non-empty JSON array - refusing to provision", entry.Name, spec.File)
	}
	dest := filepath.Join(BundledDir(), spec.File)
	if err := os.WriteFile(dest, data, 0o644); err != nil {
		return fmt.Errorf("install %s: cannot write %s beside binary: %w", entry.Name, spec.File, err)
	}
	return nil
}

// renameProducedBinary looks in the bundled dir for the file
// `go install` actually produced (case-insensitive catalog
// binary, or package tail with any /vN suffix stripped) and
// renames it to the catalog binary name. Returns "" when no
// candidate exists.
func renameProducedBinary(entry *Tool) (string, error) {
	dir := BundledDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	want := entry.Binary
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(want), ".exe") {
		want += ".exe"
	}
	pkg := strings.Split(entry.Package, "@")[0]
	tail := pkg[strings.LastIndex(pkg, "/")+1:]
	if len(tail) > 1 && tail[0] == 'v' && tail[1] >= '0' && tail[1] <= '9' {
		rest := pkg[:strings.LastIndex(pkg, "/")]
		tail = rest[strings.LastIndex(rest, "/")+1:]
	}
	for _, e := range entries {
		if e.IsDir() || e.Name() == want {
			continue
		}
		base := strings.TrimSuffix(e.Name(), ".exe")
		if strings.EqualFold(base, entry.Binary) || strings.EqualFold(base, tail) {
			dest := filepath.Join(dir, want)
			if err := os.Rename(filepath.Join(dir, e.Name()), dest); err != nil {
				return "", err
			}
			return dest, nil
		}
	}
	return "", nil
}

// githubAsset is one asset of a GitHub release.
type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// githubRelease is the subset of a release response Install needs.
type githubRelease struct {
	TagName string        `json:"tag_name"`
	Assets  []githubAsset `json:"assets"`
}

// MatchAssetPattern reports whether an asset filename matches a
// catalog asset pattern. Placeholders: {os} and {arch} match the
// runtime values, {version} matches a version like v1.2.3 or
// 1.2.3. Matching is case-insensitive. Exported for tests.
func MatchAssetPattern(pattern, assetName string) bool {
	re, err := assetPatternRegexp(pattern)
	if err != nil {
		return false
	}
	return re.MatchString(assetName)
}

// assetPatternRegexp compiles a catalog asset pattern to a regexp.
func assetPatternRegexp(pattern string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("(?i)^")
	for i := 0; i < len(pattern); {
		if pattern[i] == '{' {
			if j := strings.IndexByte(pattern[i:], '}'); j >= 0 {
				ph := pattern[i+1 : i+j]
				switch ph {
				case "os":
					b.WriteString(regexp.QuoteMeta(runtime.GOOS))
				case "arch":
					b.WriteString(regexp.QuoteMeta(runtime.GOARCH))
				case "version":
					b.WriteString(`v?[0-9][A-Za-z0-9._\-]*`)
				default:
					return nil, fmt.Errorf("unknown placeholder {%s} in asset pattern %q", ph, pattern)
				}
				i += j + 1
				continue
			}
		}
		b.WriteString(regexp.QuoteMeta(string(pattern[i])))
		i++
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

// PickReleaseAsset picks the first release asset matching the
// pattern (release order). Exported for tests.
func PickReleaseAsset(pattern string, assets []githubAsset) *githubAsset {
	for i := range assets {
		if MatchAssetPattern(pattern, assets[i].Name) {
			return &assets[i]
		}
	}
	return nil
}

// fetchRelease fetches a repo release: the catalog-pinned tag
// when pinnedTag is set (the shipped norm), else latest.
func fetchRelease(ctx context.Context, repo string) (*githubRelease, error) {
	return fetchReleaseTag(ctx, repo, "")
}

func fetchReleaseTag(ctx context.Context, repo, pinnedTag string) (*githubRelease, error) {
	url := releaseAPIURL(repo, pinnedTag)
	label := repo
	if strings.TrimSpace(pinnedTag) != "" {
		label = repo + "@" + strings.TrimSpace(pinnedTag) + " (pinned)"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "shikari-tools/1.0")
	req.Header.Set("Accept", "application/vnd.github+json")
	// A stored GitHub token lifts the unauthenticated rate limit
	// (60/hr/IP). Env only here; the value is never logged.
	if tok := os.Getenv("GITHUB_TOKEN"); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	} else if tok := os.Getenv("GH_TOKEN"); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	client, cerr := downloadHTTPClient(0)
	if cerr != nil {
		return nil, fmt.Errorf("github release lookup for %s failed: %w", label, cerr)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("github release lookup for %s failed: %s", label, RedactProxySecrets(err.Error()))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		hint := ""
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
			hint = " — likely the unauthenticated GitHub rate limit; add a token with `shikari keys add github` (or set GITHUB_TOKEN) and retry"
		}
		return nil, fmt.Errorf("github release lookup for %s: HTTP %d: %s%s", label, resp.StatusCode, strings.TrimSpace(string(body)), hint)
	}
	var rel githubRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, fmt.Errorf("github release lookup for %s: bad JSON: %w", label, err)
	}
	return &rel, nil
}

// download fetches a URL to a temp file and returns its path.
// The temp file lives in the bundled dir (same roomy filesystem
// CheckDisk measured) — os.TempDir() may be a tiny tmpfs.
// downloadAsset downloads url to a temp file that KEEPS the asset
// name's suffix: extractBinary dispatches on the suffix, and the
// old extension-less temp file made every .zip/.tar.gz release
// install as a raw archive copy (wave-2 Worker S).
func downloadAsset(ctx context.Context, url, assetName string) (string, error) {
	return downloadAs(ctx, url, assetName)
}

func download(ctx context.Context, url string) (string, error) {
	return downloadAs(ctx, url, "")
}

func downloadAs(ctx context.Context, url, assetName string) (string, error) {
	// NEXT5: resumable .part download with progress lines
	// (download_resume_next5.go). Same contract as before:
	// complete bytes in a temp file keeping the asset suffix,
	// caller removes it; checksum verification stays with the
	// installers.
	return downloadResumable(ctx, url, assetName)
}

// parseChecksums parses a checksums file ("<sha256>  <file>" or
// "<sha256> *<file>" per line) into filename → hex digest.
func parseChecksums(data []byte) map[string]string {
	out := map[string]string{}
	conflict := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 1 {
			continue
		}
		sum := strings.ToLower(fields[0])
		// NEXT38: 64-char non-hex "sum" pehle checksum
		// entry ban jata tha aur install mismatch par
		// rukta tha galat wajah se. Hex nahi to entry
		// hi nahi hai.
		if len(sum) != 64 || !isHexString(sum) {
			continue
		}
		name := ""
		if len(fields) > 1 {
			name = strings.TrimPrefix(strings.TrimPrefix(fields[len(fields)-1], "*"), "./")
		}
		// NEXT38: same filename do alag sum ke saath
		// ambiguous hai -- pehle last line chupke se
		// jeet jati thi. Conflict entry gir jati hai:
		// pin ho to pin sach, na ho to unverified named,
		// galat sum par verified daava kabhi nahi.
		if prev, dup := out[name]; dup && prev != sum {
			conflict[name] = true
			delete(out, name)
			continue
		}
		if conflict[name] {
			continue
		}
		out[name] = sum
	}
	return out
}

func isHexString(s string) bool {
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return len(s) > 0
}

// sha256File returns the hex SHA-256 of a file.
func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// findChecksumsAsset finds the release's checksums file, if one
// is published. Naming covers goreleaser checksums.txt AND jq's
// sha256sum.txt / SHA256SUMS / <asset>.sha256 sidecars (audit
// 24 Dec 2026: jq always installed unverified because
// sha256sum.txt matched neither old pattern). See
// isChecksumsAssetName in nongo_fresh.go.
func findChecksumsAsset(assets []githubAsset) *githubAsset {
	// NEXT38: exact known naam (checksums.txt /
	// sha256sum.txt / SHA256SUMS) prefixed variant se
	// pehle jeet-ta hai -- release order sach nahi hai.
	for _, want := range []string{"checksums.txt", "sha256sum.txt",
		"sha256sums.txt", "sha256sums", "checksums", "checksum.txt"} {
		for i := range assets {
			if strings.EqualFold(assets[i].Name, want) {
				return &assets[i]
			}
		}
	}
	for i := range assets {
		if isChecksumsAssetName(assets[i].Name) {
			return &assets[i]
		}
	}
	return nil
}

// extractBinary pulls the named binary out of an archive
// (.tar.gz/.tgz/.zip) into destDir, or copies a raw binary
// release. It returns the installed path. Archive entries are
// matched by base name and zip-slip paths are rejected.
func extractBinary(archivePath, binary, destDir string) (string, error) {
	return extractBinaryAs(archivePath, filepath.Base(archivePath), binary, destDir)
}

// extractBinaryAs is extractBinary with the release asset name
// supplied separately: downloads land in temp files whose names
// may not carry the asset suffix, so dispatch must key off the
// asset name, never the temp path alone.
func extractBinaryAs(archivePath, assetName, binary, destDir string) (string, error) {
	return extractBinaryAsNamed(archivePath, assetName, binary, binary, destDir)
}

// extractBinaryAsNamed is extractBinaryAs where the binary's
// name inside the archive (innerBinary, e.g. wafmeow) differs
// from the catalog binary it must land as (destBinary, e.g.
// wafme0w). Bare-binary assets ignore innerBinary.
func extractBinaryAsNamed(archivePath, assetName, innerBinary, destBinary, destDir string) (string, error) {
	lower := strings.ToLower(assetName)
	dest := filepath.Join(destDir, destBinary)
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(destBinary), ".exe") {
		dest += ".exe"
	}
	switch {
	case strings.HasSuffix(lower, ".zip"):
		return extractZipAs(archivePath, innerBinary, destBinary, destDir)
	case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz"):
		return extractTarGzAs(archivePath, innerBinary, destBinary, destDir)
	case strings.HasSuffix(lower, ".gz"):
		// Single gzipped binary (x8 linux asset shape).
		f, err := os.Open(archivePath)
		if err != nil {
			return "", err
		}
		defer f.Close()
		gz, err := gzip.NewReader(f)
		if err != nil {
			return "", fmt.Errorf("asset %s is not valid gzip: %w", assetName, err)
		}
		data, err := io.ReadAll(gz)
		if err != nil {
			return "", err
		}
		if err := os.WriteFile(dest, data, 0o755); err != nil {
			return "", err
		}
		return dest, nil
	default:
		// Raw binary release: install the file itself.
		data, err := os.ReadFile(archivePath)
		if err != nil {
			return "", err
		}
		if err := os.WriteFile(dest, data, 0o755); err != nil {
			return "", err
		}
		return dest, nil
	}
}

// wantBinary reports whether an archive entry is the binary
// (by base name, with or without .exe).
func wantBinary(entryName, binary string) bool {
	base := filepath.Base(entryName)
	return strings.EqualFold(base, binary) || strings.EqualFold(base, binary+".exe")
}

// destBinaryPath is where an extracted binary lands: the catalog
// binary name, plus .exe on Windows so Resolve and the shell both
// treat it as an executable.
func destBinaryPath(destDir, binary string) string {
	dest := filepath.Join(destDir, binary)
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(binary), ".exe") {
		dest += ".exe"
	}
	return dest
}

func extractZip(archivePath, binary, destDir string) (string, error) {
	return extractZipAs(archivePath, binary, binary, destDir)
}

// writeExtractedBinary lands one extracted binary, refusing
// the ambiguous/empty shapes (NEXT39): archive me binary
// naam ke do alag-content entry hon to pehla chupke se
// jeet jata tha (docs/example nakli pehle, asal baad me --
// install nakli par verify-fail ya galat binary), aur
// khaali entry 0-byte executable bana deti thi. Same-
// content duplicate sach hai, ek hi binary hai.
func writeExtractedBinary(archivePath, binary, destBinary, destDir string, matches [][]byte) (string, error) {
	if len(matches) == 0 {
		return "", fmt.Errorf("archive %s contains no binary named %q", filepath.Base(archivePath), binary)
	}
	for _, m := range matches[1:] {
		if !bytes.Equal(m, matches[0]) {
			return "", fmt.Errorf("archive %s contains %d distinct entries named %q with different content — ambiguous binary, refusing install", filepath.Base(archivePath), len(matches), binary)
		}
	}
	if len(matches[0]) == 0 {
		return "", fmt.Errorf("archive %s binary entry %q is empty — refusing 0-byte executable", filepath.Base(archivePath), binary)
	}
	dest := destBinaryPath(destDir, destBinary)
	if err := os.WriteFile(dest, matches[0], 0o755); err != nil {
		return "", err
	}
	return dest, nil
}

func extractZipAs(archivePath, binary, destBinary, destDir string) (string, error) {
	r, err := zip.OpenReader(archivePath)
	if err != nil {
		return "", err
	}
	defer r.Close()
	var matches [][]byte
	for _, f := range r.File {
		if strings.Contains(f.Name, "..") || strings.HasPrefix(f.Name, "/") {
			continue
		}
		if f.FileInfo().IsDir() || f.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if !wantBinary(f.Name, binary) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return "", err
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return "", err
		}
		matches = append(matches, data)
	}
	return writeExtractedBinary(archivePath, binary, destBinary, destDir, matches)
}

func extractTarGz(archivePath, binary, destDir string) (string, error) {
	return extractTarGzAs(archivePath, binary, binary, destDir)
}

func extractTarGzAs(archivePath, binary, destBinary, destDir string) (string, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var matches [][]byte
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if strings.Contains(hdr.Name, "..") || strings.HasPrefix(hdr.Name, "/") {
			continue
		}
		if !wantBinary(hdr.Name, binary) {
			continue
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return "", err
		}
		matches = append(matches, data)
	}
	return writeExtractedBinary(archivePath, binary, destBinary, destDir, matches)
}

// installGithubRelease downloads the catalog-pinned release
// asset that matches the entry's pattern (latest only when the
// entry pins no version), verifies its SHA-256 against the
// release's checksums file when one is published, extracts the
// binary into the bundled dir and chmods +x.
func installGithubRelease(ctx context.Context, entry *Tool) (*InstallResult, error) {
	if _, err := CheckDiskFor(EstimateInstallBytes(entry.Name, entry.Method)); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, githubReleaseTimeout)
	defer cancel()
	rel, err := fetchReleaseTag(ctx, entry.Repo, entry.Version)
	apiNote := ""
	if err != nil {
		// Pinned version + pinned asset SHA: the API lookup is
		// not needed to locate or trust the download, and its
		// unauthenticated rate limit must not block install
		// (lane B2 feroxbuster 403). Fall back to the direct
		// release URL; the SHA pin check below still gates it.
		if fb := pinnedReleaseFallback(entry, runtime.GOOS); fb != nil {
			rel = fb
			apiNote = "; GitHub API lookup failed, used pinned direct download URL"
		} else {
			return nil, fmt.Errorf("install %s: %w", entry.Name, err)
		}
	}
	asset := PickReleaseAsset(entry.AssetFor(runtime.GOOS), rel.Assets)
	if asset == nil {
		var names []string
		for _, a := range rel.Assets {
			names = append(names, a.Name)
		}
		return nil, fmt.Errorf("install %s: no asset of %s (%s) matches pattern %q (assets: %s)", entry.Name, entry.Repo, rel.TagName, entry.AssetFor(runtime.GOOS), strings.Join(names, ", "))
	}
	tmp, err := downloadAsset(ctx, asset.BrowserDownloadURL, asset.Name)
	if err != nil {
		return nil, fmt.Errorf("install %s: %w", entry.Name, err)
	}
	defer os.Remove(tmp)
	note := apiNote
	if entry.Version != "" {
		note = "pinned release " + entry.Version + note
	} else {
		note = "unpinned latest release " + rel.TagName + " (catalog entry pins no version)"
	}
	// Pinned asset SHA-256 (lane ALLRUN-B): checked first and
	// regardless of upstream checksums — x8/findomain publish
	// no checksums file and previously installed unverified.
	pinnedSHA := githubReleasePin(entry.Name, asset.Name)
	if pinnedSHA != "" {
		got, err := sha256File(tmp)
		if err != nil {
			return nil, fmt.Errorf("install %s: cannot hash download: %w", entry.Name, err)
		}
		if !strings.EqualFold(got, pinnedSHA) {
			return nil, fmt.Errorf("install %s: SHA-256 mismatch for %s (pinned %s, got %s) — refusing install", entry.Name, asset.Name, pinnedSHA, got)
		}
		note += "; SHA-256 verified against SHIKARI pin"
	}
	if sums := findChecksumsAssetFor(rel.Assets, asset.Name); sums != nil {
		sumsPath, err := download(ctx, sums.BrowserDownloadURL)
		if err != nil {
			return nil, fmt.Errorf("install %s: checksums download failed: %w", entry.Name, err)
		}
		defer os.Remove(sumsPath)
		data, err := os.ReadFile(sumsPath)
		if err != nil {
			return nil, fmt.Errorf("install %s: cannot read checksums file: %w", entry.Name, err)
		}
		want, ok := checksumForAsset(parseChecksums(data), asset.Name)
		if !ok {
			// NEXT38 bug: pin-verified install bhi yahan
			// gir jata tha -- checksums file me entry na
			// ho aur pin ho to else branch want="" se
			// mismatch refuse kar deta tha, jabki SHA pin
			// upar verify ho chuka tha. Ab: pin hai to
			// pin-only sach named, pin nahi to unverified
			// named -- dono proceed, jhootha refuse nahi.
			if pinnedSHA == "" {
				note += "; checksums file " + sums.Name + " published but no entry for " + asset.Name + " — installed unverified"
			} else {
				note += "; checksums file " + sums.Name + " has no entry for " + asset.Name + " — verified against SHIKARI pin only"
			}
		} else {
			got, err := sha256File(tmp)
			if err != nil {
				return nil, fmt.Errorf("install %s: cannot hash download: %w", entry.Name, err)
			}
			if got != want {
				return nil, fmt.Errorf("install %s: SHA-256 mismatch for %s (want %s, got %s) — refusing install", entry.Name, asset.Name, want, got)
			}
			note += "; SHA-256 verified against upstream " + sums.Name
		}
	} else if pinnedSHA == "" {
		note += "; no checksums file published for this release — installed unverified"
	}
	dest, err := extractBinaryAs(tmp, asset.Name, entry.Binary, BundledDir())
	if err != nil {
		return nil, fmt.Errorf("install %s: %w", entry.Name, err)
	}
	if err := provisionToolData(ctx, entry, dest); err != nil {
		return nil, err
	}
	if good, _ := Verify(entry.Binary); !good {
		return nil, fmt.Errorf("install %s: installed to %s but verification failed (no --version/--help output)", entry.Name, dest)
	}
	return &InstallResult{Name: entry.Name, Method: entry.Method, Path: dest, Status: "installed", Note: note}, nil
}

// installApt is the persistent apt installer (plan/71). The old
// system `apt-get install` is gone: the VM wipes the system apt
// layer on every replacement, so a system install is a install
// that deletes itself. See installAptPersistent in aptpersist.go.
func installApt(ctx context.Context, entry *Tool) (*InstallResult, error) {
	// Apt re-extract is local disk work (no network, no slow
	// download); the context is accepted for a uniform
	// installer signature and intentionally unused.
	_ = ctx
	return installAptPersistent(entry)
}

// pipModuleName derives the runnable module for a pip entry: an
// explicit Module wins; a non-nil empty Module is an error (the
// package has no runnable module); otherwise the package name
// with - replaced by _.
func pipModuleName(entry *Tool) (string, error) {
	if entry.Module != nil {
		if strings.TrimSpace(*entry.Module) == "" {
			return "", fmt.Errorf("tool %q (pip package %q) has no runnable module — add \"module\" to its catalog entry or pick another install method", entry.Name, entry.Package)
		}
		return *entry.Module, nil
	}
	base := entry.Package
	// Strip extras AND any version specifier / marker: a pinned
	// package ("uro==1.0.2", lane ALLRUN-B) must derive module
	// "uro", not "uro==1.0.2". The old code stripped only "[",
	// so every pinned pip entry needed an explicit Module field
	// to install at all — pinning a package silently broke its
	// launcher derivation.
	if i := strings.IndexAny(base, "[=<>~!; \t"); i >= 0 {
		base = base[:i]
	}
	return strings.ReplaceAll(base, "-", "_"), nil
}

// pipConsoleScript is one declared [console_scripts] entry
// point: `name = module:attr` from a dist-info/entry_points.txt.
type pipConsoleScript struct {
	module string
	attr   string
}

// pipIdentRe validates a dotted Python identifier path
// (module or attr). Anything else in entry_points.txt is
// malformed metadata and is never spliced into a launcher.
var pipIdentRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$`)

// pipBinaryRe validates a catalog binary name for safe use as
// sys.argv[0] inside the launcher's quoted python -c code.
var pipBinaryRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// normalizeDistName folds a distribution/module/binary name for
// comparison: lower-case, with - _ . all equivalent (PEP 503).
func normalizeDistName(name string) string {
	name = strings.ToLower(name)
	return strings.NewReplacer("-", "_", ".", "_").Replace(name)
}

// distInfoName extracts the distribution name from a
// "<name>-<version>.dist-info" directory name.
func distInfoName(dir string) string {
	base := strings.TrimSuffix(dir, ".dist-info")
	if i := strings.LastIndex(base, "-"); i > 0 && i+1 < len(base) &&
		base[i+1] >= '0' && base[i+1] <= '9' {
		return base[:i]
	}
	return base
}

// parseConsoleScripts parses the [console_scripts] section of
// an entry_points.txt into script name -> entry point.
// Malformed lines (no colon, non-identifier module/attr,
// injection-shaped values) are skipped, never trusted.
func parseConsoleScripts(data []byte) map[string]pipConsoleScript {
	out := map[string]pipConsoleScript{}
	section := ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if section != "console_scripts" {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		// Strip an extras suffix: `mod:func [extra1,extra2]`.
		if i := strings.Index(value, "["); i >= 0 {
			value = strings.TrimSpace(value[:i])
		}
		mod, attr, ok := strings.Cut(value, ":")
		mod, attr = strings.TrimSpace(mod), strings.TrimSpace(attr)
		if name == "" || strings.ContainsAny(name, " \t") ||
			!pipIdentRe.MatchString(mod) || !pipIdentRe.MatchString(attr) {
			continue
		}
		out[name] = pipConsoleScript{module: mod, attr: attr}
	}
	return out
}

// pipConsoleScriptFor finds the declared console-script entry
// point for binary in pylibs/*.dist-info/entry_points.txt —
// the metadata pip itself installed, present at launcher-write
// time. This is the authoritative entry point: it is what the
// package declares for exactly this command name, it works
// when the binary name differs from the module (awscli -> aws,
// scoutsuite -> scout), and it runs the entry module as part
// of its package, so absolute intra-package imports resolve
// (ghauri: ghauri = ghauri.scripts.ghauri:main; file mode
// `python pylibs/ghauri/ghauri.py` broke those imports).
// Dependency dist-infos are scanned too but only an exact
// script-name match counts; on ties an exact-case match and a
// dist-info whose name matches the module/binary win, so a
// stale dist-info from an earlier pip --target install cannot
// silently shadow the current one. ReadDir order is sorted,
// so the choice is deterministic.
func pipConsoleScriptFor(binary, module string) (pipConsoleScript, bool) {
	pylibs := filepath.Join(BundledDir(), "pylibs")
	entries, err := os.ReadDir(pylibs)
	if err != nil {
		return pipConsoleScript{}, false
	}
	moduleTop := strings.Split(module, ".")[0]
	var best pipConsoleScript
	bestScore := -1
	for _, e := range entries {
		if !e.IsDir() || !strings.HasSuffix(e.Name(), ".dist-info") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(pylibs, e.Name(), "entry_points.txt"))
		if err != nil {
			continue
		}
		for name, cs := range parseConsoleScripts(data) {
			score := -1
			switch {
			case name == binary:
				score = 2
			case strings.EqualFold(name, binary):
				score = 1
			default:
				continue
			}
			dist := normalizeDistName(distInfoName(e.Name()))
			if dist == normalizeDistName(moduleTop) || dist == normalizeDistName(binary) {
				score += 2
			}
			if score > bestScore {
				best, bestScore = cs, score
			}
		}
	}
	return best, bestScore >= 0
}

// pipConsoleInvoke renders the launcher command line for a
// console-script entry point, mirroring the wrapper pip would
// generate (sys.argv[0] is the command name, exit code is the
// callable's return). Quoting differs per shell: the .bat form
// wraps the code in double quotes, so argv[0] uses single
// quotes inside; the sh form wraps in single quotes, so
// argv[0] uses double quotes inside. A binary name that is
// not plain-safe omits the argv[0] assignment rather than
// risk breaking the quoting.
func pipConsoleInvoke(binary string, cs pipConsoleScript, windows bool) string {
	first := strings.Split(cs.attr, ".")[0]
	argv0 := ""
	if pipBinaryRe.MatchString(binary) {
		if windows {
			argv0 = "sys.argv[0]='" + binary + "'; "
		} else {
			argv0 = "sys.argv[0]=\"" + binary + "\"; "
		}
	}
	code := "import sys; " + argv0 + "from " + cs.module + " import " + first +
		"; sys.exit(" + cs.attr + "())"
	if windows {
		return pythonInvokePrefix() + " -c \"" + code + "\" %*"
	}
	return "exec " + pythonInvokePrefix() + " -c '" + code + "' \"$@\""
}

// pipEntryRel returns the pylibs-relative path of a pip package's
// same-named entry file (<module>/<module>.py), or "" when there
// is none or a __main__.py exists. File mode is the LAST resort
// (plan/84 Batch C, sqlmap shape): running the entry file
// directly puts its directory, not pylibs, at sys.path[0], so
// any absolute intra-package import in it breaks (ghauri,
// 5 Dec 2026). writePipLauncher therefore prefers, in order:
// the declared console-script entry point, then `python -m`
// (when __main__.py exists pipEntryRel is ""), and only then
// this file mode for a self-contained entry module with no
// declared entry point and no __main__.py.
func pipEntryRel(module string) string {
	parts := strings.Split(module, ".")
	leaf := parts[len(parts)-1]
	pkgDir := filepath.Join(append([]string{BundledDir(), "pylibs"}, parts...)...)
	if _, err := os.Stat(filepath.Join(pkgDir, leaf+".py")); err != nil {
		return ""
	}
	if _, err := os.Stat(filepath.Join(pkgDir, "__main__.py")); err == nil {
		return ""
	}
	return strings.Join(append(parts, leaf+".py"), "/")
}

// findPython locates a Python 3 interpreter for pip installs:
// python, then the Windows py launcher (py -3), then python3.
// Returns the argv prefix and the launcher invoke prefix. Many
// Windows installs ship only the py launcher on PATH; assuming
// `python` made every pip install a dead end there.
func findPython() (argv []string, invoke string, err error) {
	candidates := [][]string{{"python"}, {"py", "-3"}, {"python3"}}
	if runtime.GOOS != "windows" {
		candidates = [][]string{{"python3"}, {"python"}}
	}
	for _, c := range candidates {
		if path, lerr := exec.LookPath(c[0]); lerr == nil {
			argv = append([]string{path}, c[1:]...)
			return argv, strings.Join(c, " "), nil
		}
	}
	if runtime.GOOS == "windows" {
		return nil, "", fmt.Errorf("python not found on PATH (checked python, py, python3) — install Python 3 from https://www.python.org/downloads/ (tick \"Add python.exe to PATH\"), reopen the terminal, then retry: shikari tools install <name>")
	}
	return nil, "", fmt.Errorf("python3 not found on PATH (checked python3, python) — BLOCKED (named prerequisite): pip/git tools launch via python3; install Python 3 with your OS package manager (admin; Debian/Ubuntu: python3 + python3-pip) or a per-user Python from https://www.python.org/downloads/, reopen the terminal, then retry; SHIKARI never runs sudo")
}

// pythonInvokePrefix is the interpreter command baked into pip
// launchers, matching findPython's discovery; falls back to the
// platform default name when discovery fails at launcher time.
func pythonInvokePrefix() string {
	if _, invoke, err := findPython(); err == nil {
		return invoke
	}
	if runtime.GOOS == "windows" {
		return "python"
	}
	return "python3"
}

// writePipLauncher writes <bundled>/<binary>: a small shell script
// that runs the pip package with the pip target dir on
// PYTHONPATH. Entry-point precedence (see pipEntryRel): declared
// console script, then `python3 -m <module>`, then same-named
// entry file. On Windows it writes <bundled>/<binary>.bat instead
// (a .sh launcher cannot run there) with %* forwarding, and
// Resolve finds .bat launchers (see resolve.go). The .bat name
// keeps the catalog binary name — the launcher file is
// <binary>.bat, not <binary>.
func writePipLauncher(entry *Tool, module string) (string, error) {
	if runtime.GOOS == "windows" {
		dest := filepath.Join(BundledDir(), entry.Binary+".bat")
		invoke := pythonInvokePrefix() + " -m " + module + " %*"
		if cs, ok := pipConsoleScriptFor(entry.Binary, module); ok {
			invoke = pipConsoleInvoke(entry.Binary, cs, true)
		} else if rel := pipEntryRel(module); rel != "" {
			invoke = pythonInvokePrefix() + " \"%~dp0pylibs\\" + strings.ReplaceAll(rel, "/", "\\") + "\" %*"
		}
		script := "@echo off\r\n" +
			"rem shikari-managed launcher for " + entry.Name + " (pip package " + entry.Package + ")\r\n" +
			"rem Installed by `shikari tools install`; do not edit by hand.\r\n" +
			"set \"PYTHONPATH=%~dp0pylibs;%PYTHONPATH%\"\r\n" +
			"set \"PYTHONDONTWRITEBYTECODE=1\"\r\n" +
			"set \"PYTHONUTF8=1\"\r\n" +
			invoke + "\r\n"
		if err := os.WriteFile(dest, []byte(script), 0o755); err != nil {
			return "", err
		}
		return dest, nil
	}
	invoke := "exec " + pythonInvokePrefix() + " -m " + module + " \"$@\""
	if cs, ok := pipConsoleScriptFor(entry.Binary, module); ok {
		invoke = pipConsoleInvoke(entry.Binary, cs, false)
	} else if rel := pipEntryRel(module); rel != "" {
		invoke = "exec " + pythonInvokePrefix() + " \"$BUNDLED_DIR/pylibs/" + rel + "\" \"$@\""
	}
	dest := filepath.Join(BundledDir(), entry.Binary)
	script := "#!/bin/sh\n" +
		"# shikari-managed launcher for " + entry.Name + " (pip package " + entry.Package + ")\n" +
		"# Installed by `shikari tools install`; do not edit by hand.\n" +
		// dirname is an external command: a restricted caller
		// PATH would break the launcher before it runs
		// anything (same fix as the apt launcher, plan/71).
		"PATH=\"/usr/bin:/bin${PATH:+:$PATH}\"\n" +
		"export PATH\n" +
		"BUNDLED_DIR=\"$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\"\n" +
		"PYTHONPATH=\"$BUNDLED_DIR/pylibs${PYTHONPATH:+:$PYTHONPATH}\"\n" +
		"export PYTHONPATH\n" +
		// Lane C: a read-only pylibs tree must not die on
		// __pycache__ write attempts.
		"PYTHONDONTWRITEBYTECODE=1\n" +
		"export PYTHONDONTWRITEBYTECODE\n" +
		"PYTHONUTF8=1\n" +
		"export PYTHONUTF8\n" +
		invoke + "\n"
	if err := os.WriteFile(dest, []byte(script), 0o755); err != nil {
		return "", err
	}
	return dest, nil
}

// RefreshStalePipLaunchers rewrites pip launchers that still
// use file mode (python pylibs/<pkg>/<pkg>.py) although the
// package declares a console script. File mode puts the package
// dir at sys.path[0], so `from uro.utils import` resolves uro
// to uro.py itself and dies (lane E1 uro, 20 Dec 2026: launcher
// predated console-script precedence, repair never rewrote it
// because the binary was not missing). Returns refreshed tool
// names; a launcher already on the console script, or a package
// with no declared script, is untouched.
func RefreshStalePipLaunchers() []string {
	cat, err := DefaultCatalog()
	if err != nil {
		return nil
	}
	var out []string
	for i := range cat.Tools {
		t := &cat.Tools[i]
		if t.Method != "pip" {
			continue
		}
		module, merr := pipModuleName(t)
		if merr != nil {
			continue
		}
		if _, ok := pipConsoleScriptFor(t.Binary, module); !ok {
			continue
		}
		launcher := filepath.Join(BundledDir(), t.Binary)
		if runtime.GOOS == "windows" {
			launcher += ".bat"
		}
		data, err := os.ReadFile(launcher)
		if err != nil {
			continue // missing launcher is repair's reinstall lane
		}
		if !strings.Contains(string(data), "pylibs") || strings.Contains(string(data), "from ") {
			continue // not file-mode, or already console-script
		}
		if _, err := writePipLauncher(t, module); err == nil {
			out = append(out, t.Name)
		}
	}
	return out
}

// installPip installs into <bundled>/pylibs and writes a launcher
// script <bundled>/<binary> that execs `python3 -m <module>`.
// On Windows pip is driven as `python -m pip` (pip3/pip may not
// be on PATH) and the launcher is a .bat file (see
// writePipLauncher).
func installPip(ctx context.Context, entry *Tool) (*InstallResult, error) {
	if _, err := CheckDiskFor(EstimateInstallBytes(entry.Name, entry.Method)); err != nil {
		return nil, err
	}
	module, err := pipModuleName(entry)
	if err != nil {
		return nil, fmt.Errorf("install %s: %w", entry.Name, err)
	}
	ctx, cancel := context.WithTimeout(ctx, pipInstallTimeout)
	defer cancel()
	target := filepath.Join(BundledDir(), "pylibs")
	argv, _, err := findPython()
	if err != nil {
		return nil, fmt.Errorf("install %s: %w", entry.Name, err)
	}
	if strings.HasPrefix(entry.Package, "git+") {
		// e.g. ghauri: pip shells out to git for a git+https
		// package — name that prerequisite before pip fails.
		if _, gerr := requireGit(entry.Name); gerr != nil {
			return nil, gerr
		}
	}
	// Fresh Debian/Ubuntu: python3 present, pip module absent.
	// Bootstrap root-free (ensurepip --user / private venv);
	// never sudo. See ensurePip in nongo_fresh.go.
	pipArgv, pipNote, err := ensurePip(ctx, argv)
	if err != nil {
		return nil, fmt.Errorf("install %s: %w", entry.Name, err)
	}
	pipArgs := append(append([]string{}, pipArgv[1:]...), "-m", "pip", "install", "--target", target, entry.Package)
	downloadProgressf("install %s (pip): downloading %s into %s ...", entry.Name, entry.Package, target)
	out, err := runCmdLabel(ctx, "", bundledPathEnv(), "install "+entry.Name+" (pip)", pipArgv[0], pipArgs...)
	if err != nil {
		return nil, fmt.Errorf("install %s: %w", entry.Name, err)
	}
	_ = out
	// Lane C: elevated pip leaves package subdirs with a
	// protected DACL the normal user cannot read
	// (PermissionError class: shodan/arjun/uro). Repair the
	// pylibs subtree ACL before writing/verifying the
	// launcher; a repair failure is named, and verification
	// below remains the honest gate.
	removeStdlibShadow()
	aclNote, aclErr := RepairPylibsACL()
	if aclErr != nil {
		return nil, fmt.Errorf("install %s: %w", entry.Name, aclErr)
	}
	dest, err := writePipLauncher(entry, module)
	if err != nil {
		return nil, fmt.Errorf("install %s: cannot write launcher: %w", entry.Name, err)
	}
	if good, _ := Verify(entry.Binary); !good {
		return nil, fmt.Errorf("install %s: installed to %s but verification failed (no --version/--help output)", entry.Name, dest)
	}
	note := aclNote
	if pipNote != "" {
		if note != "" {
			note += "; "
		}
		note += pipNote
	}
	return &InstallResult{Name: entry.Name, Method: entry.Method, Path: dest, Status: "installed", Note: note}, nil
}
