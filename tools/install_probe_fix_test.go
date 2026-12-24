package tools

// Regression tests for the 15 Dec 2026 installer/probe fixes:
//  1. pip launcher must prefer the declared console-script entry
//     point (dist-info/entry_points.txt) over same-named-file mode
//     (ghauri shape: no __main__.py, entry module does absolute
//     intra-package imports, file mode breaks it).
//  2. Install command capture must return promptly when the
//     context kills the parent even if a grandchild still holds
//     the output pipe (go install compiler grandchildren).
//  3. Version probe must retry once with a longer window after a
//     timeout (load artifact), and must not block on a grandchild
//     holding the probe pipe; a timeout is distinguished from
//     proven-broken and never prunes the manifest.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// wbTempDir is t.TempDir with a retrying cleanup: a fixture
// grandchild may still be running (holding its exe / the
// install output file open) when the test ends, and Windows
// refuses to delete open files. Cleanup waits for the
// grandchild to exit instead of failing the test.
func wbTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "wbtest-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		deadline := time.Now().Add(15 * time.Second)
		for {
			if err := os.RemoveAll(dir); err == nil || time.Now().After(deadline) {
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
	})
	return dir
}

// buildWBHelper compiles a tiny Go fixture program and returns
// its path. Skips (never fails) when the toolchain cannot build.
func buildWBHelper(t *testing.T, name, prog string) string {
	t.Helper()
	dir := wbTempDir(t)
	src := filepath.Join(dir, name+".go")
	if err := os.WriteFile(src, []byte(prog), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, name)
	if runtime.GOOS == "windows" {
		out += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", out, src)
	cmd.Env = append(os.Environ(), "GO111MODULE=off", "CGO_ENABLED=0")
	if raw, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("cannot build fixture %s: %v: %s", name, err, raw)
	}
	return out
}

// The grandchild sleeps 12s: with pipe capture (the old code)
// runCmd blocks until it exits (~12s total), so a 6s threshold
// still catches the regression with 2x margin, while load
// latency on process spawn/kill (4.14s total observed under
// full-suite load, 15 Dec 2026, vs ~0.7s quiet) no longer
// false-fails it. The 6s-grandchild/3.5s-threshold shape could
// not separate those two cases.
const wbGrandchildProg = `package main

import (
	"os"
	"os/exec"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "child" {
		time.Sleep(12 * time.Second)
		return
	}
	c := exec.Command(os.Args[0], "child")
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	_ = c.Start()
	time.Sleep(12 * time.Second)
}
`

// Slow first invocation (marker absent: sleep, or spawn a
// pipe-holding grandchild when WB_GRANDCHILD=1), fast version
// print afterwards.
const wbSlowThenFastProg = `package main

import (
	"fmt"
	"os"
	"os/exec"
	"time"
)

func main() {
	marker := os.Getenv("WB_MARKER")
	if marker != "" {
		if _, err := os.Stat(marker); err != nil {
			_ = os.WriteFile(marker, []byte("x"), 0o644)
			if os.Getenv("WB_GRANDCHILD") == "1" {
				c := exec.Command(os.Args[0], "child")
				c.Stdout = os.Stdout
				c.Stderr = os.Stderr
				_ = c.Start()
				time.Sleep(6 * time.Second)
				return
			}
			time.Sleep(2500 * time.Millisecond)
		}
	}
	if len(os.Args) > 1 && os.Args[1] == "child" {
		time.Sleep(6 * time.Second)
		return
	}
	fmt.Println("slowtool 1.0")
}
`

func wbWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Ghauri shape: pylibs/ghauri/{__init__.py,ghauri.py,scripts/},
// NO __main__.py, dist-info declares
// ghauri = ghauri.scripts.ghauri:main. File mode
// (python pylibs/ghauri/ghauri.py) breaks absolute intra-package
// imports; the launcher must use the console-script entry point.
func TestWBPipLauncherPrefersConsoleScript(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(BundledDirEnv, dir)
	py := filepath.Join(dir, "pylibs")
	wbWrite(t, filepath.Join(py, "ghauri", "__init__.py"), "")
	wbWrite(t, filepath.Join(py, "ghauri", "ghauri.py"),
		"from ghauri.scripts.ghauri import main\n")
	wbWrite(t, filepath.Join(py, "ghauri", "scripts", "ghauri.py"),
		"def main():\n    print('Ghauri 1.4.3')\n")
	// gui_scripts decoy first: only [console_scripts] counts.
	wbWrite(t, filepath.Join(py, "ghauri-1.4.3.dist-info", "entry_points.txt"),
		"[gui_scripts]\nghauri = wrong.module:main\n\n[console_scripts]\nghauri = ghauri.scripts.ghauri:main\n")
	// Dependency dist-info with a different script name: no match.
	wbWrite(t, filepath.Join(py, "chardet-7.7.0.dist-info", "entry_points.txt"),
		"[console_scripts]\nchardetect = chardet.cli:main\n")

	mod := "ghauri"
	e := &Tool{Name: "ghauri", Binary: "ghauri",
		Package: "git+https://github.com/r0oth3x49/ghauri.git", Module: &mod}
	dest, err := writePipLauncher(e, "ghauri")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if !strings.Contains(s, "from ghauri.scripts.ghauri import main") {
		t.Fatalf("launcher must invoke declared console-script entry point, got:\n%s", s)
	}
	if strings.Contains(s, "ghauri.py") || strings.Contains(s, "-m ghauri") {
		t.Fatalf("launcher must not use file mode or -m when a console script is declared, got:\n%s", s)
	}
}

// Console script also wins when __main__.py exists and when the
// binary name differs from the module (awscli -> aws shape).
func TestWBPipLauncherConsoleScriptBinaryNeModule(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(BundledDirEnv, dir)
	py := filepath.Join(dir, "pylibs")
	wbWrite(t, filepath.Join(py, "awscli", "__init__.py"), "")
	wbWrite(t, filepath.Join(py, "awscli", "__main__.py"), "")
	wbWrite(t, filepath.Join(py, "awscli-1.0.dist-info", "entry_points.txt"),
		"[console_scripts]\naws = awscli.clidriver:main [extra]\n")
	e := &Tool{Name: "awscli", Binary: "aws", Package: "awscli"}
	dest, err := writePipLauncher(e, "awscli")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "from awscli.clidriver import main") {
		t.Fatalf("launcher must use console script for binary aws, got:\n%s", data)
	}
}

// Fallbacks unchanged: __main__.py without a console script
// stays `python -m`; same-named file without __main__.py and
// without a console script stays file mode (legacy sqlmap shape
// with no dist-info metadata present).
func TestWBPipLauncherFallbacks(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(BundledDirEnv, dir)
	py := filepath.Join(dir, "pylibs")
	wbWrite(t, filepath.Join(py, "hasmain", "__init__.py"), "")
	wbWrite(t, filepath.Join(py, "hasmain", "__main__.py"), "")
	wbWrite(t, filepath.Join(py, "hasmain", "hasmain.py"), "")
	e := &Tool{Name: "hasmain", Binary: "hasmain", Package: "hasmain"}
	dest, err := writePipLauncher(e, "hasmain")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(dest)
	if !strings.Contains(string(data), "-m hasmain") {
		t.Fatalf("want python -m fallback, got:\n%s", data)
	}

	wbWrite(t, filepath.Join(py, "legacy", "__init__.py"), "")
	wbWrite(t, filepath.Join(py, "legacy", "legacy.py"), "print('legacy')\n")
	e2 := &Tool{Name: "legacy", Binary: "legacy", Package: "legacy"}
	dest2, err := writePipLauncher(e2, "legacy")
	if err != nil {
		t.Fatal(err)
	}
	data2, _ := os.ReadFile(dest2)
	if !strings.Contains(string(data2), "legacy.py") || strings.Contains(string(data2), "-m legacy") {
		t.Fatalf("want file-mode fallback, got:\n%s", data2)
	}
}

// Malformed / injection-shaped entry_points lines are ignored,
// never spliced into the launcher.
func TestWBPipLauncherRejectsMalformedEntryPoint(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(BundledDirEnv, dir)
	py := filepath.Join(dir, "pylibs")
	wbWrite(t, filepath.Join(py, "evil", "__init__.py"), "")
	wbWrite(t, filepath.Join(py, "evil", "__main__.py"), "")
	wbWrite(t, filepath.Join(py, "evil-1.0.dist-info", "entry_points.txt"),
		"[console_scripts]\nevil = os:system; import os\n")
	e := &Tool{Name: "evil", Binary: "evil", Package: "evil"}
	dest, err := writePipLauncher(e, "evil")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(dest)
	if strings.Contains(string(data), "os:system") || strings.Contains(string(data), "from os import") {
		t.Fatalf("malformed entry point must be ignored, got:\n%s", data)
	}
	if !strings.Contains(string(data), "-m evil") {
		t.Fatalf("want -m fallback after rejecting malformed entry, got:\n%s", data)
	}
}

// runCmd with a context timeout must return promptly after the
// parent is killed, even though a grandchild still holds the
// inherited stdout/stderr pipe (the afrog/go-install 600s
// silence mechanism).
func TestWBRunCmdGrandchildPipeDoesNotBlock(t *testing.T) {
	t.Setenv(BundledDirEnv, wbTempDir(t))
	helper := buildWBHelper(t, "wbparent", wbGrandchildProg)
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := runCmd(ctx, "", nil, helper, "parent")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("want timeout error from runCmd")
	}
	if elapsed > 6*time.Second {
		t.Fatalf("runCmd took %v total (ctx 600ms, grandchild holds pipe 12s); want prompt return well under the grandchild lifetime", elapsed)
	}
}

// A probe that times out once (load) but answers fast on retry
// must verify: the 13 false-broken verdicts were exactly this.
func TestWBProbeRetriesAfterTimeout(t *testing.T) {
	helper := buildWBHelper(t, "wbslow", wbSlowThenFastProg)
	t.Setenv("WB_MARKER", filepath.Join(t.TempDir(), "marker"))
	t.Setenv("WB_GRANDCHILD", "")
	start := time.Now()
	ver, ok, timedOut := runVersionProbeTimeout(helper, time.Second)
	elapsed := time.Since(start)
	if !ok || timedOut || ver != "slowtool 1.0" {
		t.Fatalf("want retry to verify slow-then-fast binary, got ok=%v timedOut=%v ver=%q elapsed=%v", ok, timedOut, ver, elapsed)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("probe retry took %v; want bounded", elapsed)
	}
}

// A probe whose first invocation spawns a pipe-holding
// grandchild and hangs must still return (bounded) and retry.
func TestWBProbeGrandchildPipeDoesNotBlock(t *testing.T) {
	helper := buildWBHelper(t, "wbprobe", wbSlowThenFastProg)
	t.Setenv("WB_MARKER", filepath.Join(t.TempDir(), "marker"))
	t.Setenv("WB_GRANDCHILD", "1")
	start := time.Now()
	ver, ok, timedOut := runVersionProbeTimeout(helper, 600*time.Millisecond)
	elapsed := time.Since(start)
	if !ok || timedOut || ver != "slowtool 1.0" {
		t.Fatalf("want probe to survive grandchild pipe and verify on retry, got ok=%v timedOut=%v ver=%q elapsed=%v", ok, timedOut, ver, elapsed)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("probe blocked %v on grandchild pipe; want bounded return", elapsed)
	}
}

// Per-method install caps pinned to the evidence: go installs
// must clear the worst legitimate cold build observed (cloudfox
// 7+ min; afrog 178s warm; nosqli >180s cold), pip/github keep
// the 3-minute fail-fast cap (no evidence to raise them).
func TestWBInstallTimeouts(t *testing.T) {
	if goInstallTimeout != 15*time.Minute {
		t.Fatalf("goInstallTimeout = %v, want 15m", goInstallTimeout)
	}
	if pipInstallTimeout != 3*time.Minute || githubReleaseTimeout != 3*time.Minute {
		t.Fatalf("pip/github caps = %v/%v, want 3m/3m", pipInstallTimeout, githubReleaseTimeout)
	}
	if installTimeout != goInstallTimeout {
		t.Fatalf("installTimeout (repair upper bound) = %v, want %v", installTimeout, goInstallTimeout)
	}
	if verifyTimeout != 10*time.Second || verifyRetryTimeout != 30*time.Second {
		t.Fatalf("probe windows = %v/%v, want 10s/30s", verifyTimeout, verifyRetryTimeout)
	}
}

// A double probe timeout is reported as timedOut (distinguished
// from proven broken), and --help is never tried after it.
// Proof is the invocation count, not a tight wall clock: under
// suite load the 0.5s+1.5s windows stretched to 37s (verify139)
// while the behaviour was correct, and a 3.5s bound also sat
// 150ms from the quiet-machine elapsed. The fixture logs every
// invocation before sleeping; exactly 2 lines (--version +
// retry) proves --help added no second pair of windows.
func TestWBProbeDoubleTimeoutDistinguished(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "probe.log")
	t.Setenv("WB_PROBE_LOG", log)
	src := filepath.Join(dir, "wbhangs.go")
	prog := "package main\n\nimport (\n\t\"os\"\n\t\"strings\"\n\t\"time\"\n)\n\nfunc main() {\n\tif p := os.Getenv(\"WB_PROBE_LOG\"); p != \"\" {\n\t\tf, _ := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)\n\t\tif f != nil {\n\t\t\t_, _ = f.WriteString(strings.Join(os.Args[1:], \" \") + \"\\n\")\n\t\t\t_ = f.Close()\n\t\t}\n\t}\n\ttime.Sleep(30 * time.Second)\n}\n"
	if err := os.WriteFile(src, []byte(prog), 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "wbhangs")
	if runtime.GOOS == "windows" {
		path += ".exe"
	}
	build := exec.Command("go", "build", "-o", path, src)
	build.Env = append(os.Environ(), "GO111MODULE=off", "CGO_ENABLED=0")
	if raw, err := build.CombinedOutput(); err != nil {
		t.Skipf("cannot build hanging-binary fixture: %v: %s", err, raw)
	}
	start := time.Now()
	// 2s first window (6s retry): the fixture is a freshly built
	// exe; under full-suite load its first-run scan/startup can
	// exceed a 1.5s retry window before main writes the log line,
	// which made the invocation count race the kill (suite
	// 2026-12-19: only one --version logged, timedOut correct).
	// The exact-two-invocations assertion below is unchanged.
	ver, ok, timedOut := runVersionProbeTimeout(path, 2*time.Second)
	elapsed := time.Since(start)
	if ok || !timedOut || ver != "" {
		t.Fatalf("want ok=false timedOut=true, got ok=%v timedOut=%v ver=%q", ok, timedOut, ver)
	}
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatalf("probe log missing: %v", err)
	}
	lines := strings.Fields(string(data))
	if len(lines) != 2 || lines[0] != "--version" || lines[1] != "--version" {
		t.Fatalf("probe invocations = %q, want exactly [--version --version] (no --help pair)", string(data))
	}
	// Generous stall bound only: a hung probe (30s sleeper never
	// killed) still fails; load stretch does not.
	if elapsed > 25*time.Second {
		t.Fatalf("double-timeout probe took %v; want bounded by first+retry windows", elapsed)
	}
}

// Status must never prune a timed-out tool's manifest entry.
func TestWBPruneNamesSkipsTimeout(t *testing.T) {
	broken := []BrokenTool{
		{Name: "silenttool"},
		{Name: "slowtool", TimedOut: true},
		{Name: "errtool"},
	}
	got := pruneNames(broken)
	if len(got) != 2 || got[0] != "silenttool" || got[1] != "errtool" {
		t.Fatalf("pruneNames = %v, want [silenttool errtool]", got)
	}
	if got := pruneNames([]BrokenTool{{Name: "slowtool", TimedOut: true}}); len(got) != 0 {
		t.Fatalf("pruneNames(all timed out) = %v, want empty", got)
	}
}
