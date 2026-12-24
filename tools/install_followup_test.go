package tools

// Worker E follow-up regressions (15 Dec 2026):
//  1. portable 64-bit mingw wiring for `go install` (the PATH
//     gcc is 32-bit; jaeles/jsluice/jsleak need x86_64 mingw,
//     jsleak also needs libpcre via pkg-config);
//  2. repair-pass budget arithmetic (a cold go install must
//     not be strangled by the pass budget).

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// fakeCompilerProbe builds fake 32-bit PATH and portable
// 64-bit compiler dirs plus a fake PCRE prefix, all under
// t.TempDir(), with a fake dumpmachine keyed by gcc path.
type fakeCompiler struct {
	probe       compilerProbe
	path32Bin   string
	portableBin string
	pcreDir     string
}

func newFakeCompiler(t *testing.T) *fakeCompiler {
	t.Helper()
	root := t.TempDir()
	mk := func(rel string, files ...string) string {
		dir := filepath.Join(root, rel)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if err := os.WriteFile(filepath.Join(dir, f), []byte("fake"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	fc := &fakeCompiler{
		path32Bin:   mk("mingw32-bin", "gcc.exe"),
		portableBin: mk("winlibs-bin", "gcc.exe", "g++.exe", "pkgconf.exe"),
		pcreDir:     mk("pcre-pkgconfig", "libpcre.pc"),
	}
	targets := map[string]string{
		filepath.Join(fc.path32Bin, "gcc.exe"):   "mingw32",
		filepath.Join(fc.portableBin, "gcc.exe"): "x86_64-w64-mingw32",
	}
	fc.probe = compilerProbe{
		goos: "windows",
		exists: func(path string) bool {
			st, err := os.Stat(path)
			return err == nil && !st.IsDir()
		},
		dumpMachine:      func(gcc string) string { return targets[gcc] },
		portableBins:     []string{fc.portableBin},
		pcrePkgConfigDir: fc.pcreDir,
	}
	return fc
}

func envGet(t *testing.T, env []string, key string) string {
	t.Helper()
	v, ok := envValue(env, key)
	if !ok {
		t.Fatalf("env has no %s: %v", key, env)
	}
	return v
}

func TestWEGoInstallEnvPicksPortableOver32BitPath(t *testing.T) {
	fc := newFakeCompiler(t)
	env := []string{"PATH=" + fc.path32Bin + `;C:\Windows\System32`}
	out := fc.probe.goInstallEnv(env, "jaeles")
	if got := envGet(t, out, "PATH"); !strings.HasPrefix(got, fc.portableBin+";"+fc.path32Bin) {
		t.Fatalf("PATH = %q; want portable bin prepended before 32-bit bin", got)
	}
	if got := envGet(t, out, "CC"); got != filepath.Join(fc.portableBin, "gcc.exe") {
		t.Fatalf("CC = %q; want portable gcc", got)
	}
	if got := envGet(t, out, "CXX"); got != filepath.Join(fc.portableBin, "g++.exe") {
		t.Fatalf("CXX = %q; want portable g++", got)
	}
	if got := envGet(t, out, "CGO_ENABLED"); got != "1" {
		t.Fatalf("CGO_ENABLED = %q; want explicit 1 when wiring a compiler", got)
	}
	if _, ok := envValue(out, "PKG_CONFIG_PATH"); ok {
		t.Fatal("non-jsleak tool must not get PCRE pkg-config wiring")
	}
	// Input env must not be mutated.
	if len(env) != 1 || strings.Contains(env[0], fc.portableBin) {
		t.Fatalf("input env mutated: %v", env)
	}
}

func TestWEGoInstallEnvJsleakPcre(t *testing.T) {
	fc := newFakeCompiler(t)
	env := []string{"PATH=" + fc.path32Bin}
	out := fc.probe.goInstallEnv(env, "jsleak")
	if got := envGet(t, out, "PKG_CONFIG_PATH"); got != fc.pcreDir {
		t.Fatalf("PKG_CONFIG_PATH = %q; want %q", got, fc.pcreDir)
	}
	if got := envGet(t, out, "PKG_CONFIG"); got != filepath.Join(fc.portableBin, "pkgconf.exe") {
		t.Fatalf("PKG_CONFIG = %q; want portable pkgconf", got)
	}

	// PCRE prefix absent: compiler still wired, no pkg-config
	// keys invented, no hard failure.
	fc.probe.pcrePkgConfigDir = filepath.Join(t.TempDir(), "nope")
	out = fc.probe.goInstallEnv(env, "jsleak")
	if got := envGet(t, out, "CC"); got != filepath.Join(fc.portableBin, "gcc.exe") {
		t.Fatalf("CC = %q; want portable gcc even without PCRE", got)
	}
	if _, ok := envValue(out, "PKG_CONFIG_PATH"); ok {
		t.Fatal("PKG_CONFIG_PATH set despite absent PCRE prefix")
	}
	if _, ok := envValue(out, "PKG_CONFIG"); ok {
		t.Fatal("PKG_CONFIG set despite absent PCRE prefix")
	}
}

func TestWEGoInstallEnvKeeps64BitPathGcc(t *testing.T) {
	fc := newFakeCompiler(t)
	env := []string{"PATH=" + fc.portableBin + ";" + fc.path32Bin}
	out := fc.probe.goInstallEnv(env, "jaeles")
	if !reflect.DeepEqual(out, env) {
		t.Fatalf("64-bit PATH gcc must be left exactly as-is:\n got %v\nwant %v", out, env)
	}
	// jsleak still gets PCRE wiring, pkgconf from the PATH dir.
	out = fc.probe.goInstallEnv(env, "jsleak")
	if got := envGet(t, out, "PKG_CONFIG_PATH"); got != fc.pcreDir {
		t.Fatalf("PKG_CONFIG_PATH = %q; want %q", got, fc.pcreDir)
	}
	if got := envGet(t, out, "PKG_CONFIG"); got != filepath.Join(fc.portableBin, "pkgconf.exe") {
		t.Fatalf("PKG_CONFIG = %q; want pkgconf next to PATH gcc", got)
	}
	if _, ok := envValue(out, "CC"); ok {
		t.Fatal("CC must not be invented when PATH gcc is already 64-bit")
	}
}

func TestWEGoInstallEnvRespectsVerifiedCCAndOverride(t *testing.T) {
	fc := newFakeCompiler(t)
	cc := filepath.Join(fc.portableBin, "gcc.exe")
	env := []string{"PATH=" + fc.path32Bin, "CC=" + cc}
	if out := fc.probe.goInstallEnv(env, "jaeles"); !reflect.DeepEqual(out, env) {
		t.Fatalf("verified 64-bit CC must be respected:\n got %v\nwant %v", out, env)
	}

	// $SHIKARI_MINGW64_BIN is honoured when the known locations
	// do not exist (the version-named path will rot).
	fc.probe.portableBins = []string{filepath.Join(t.TempDir(), "gone")}
	env = []string{"PATH=" + fc.path32Bin, mingwBinEnv + "=" + fc.portableBin}
	out := fc.probe.goInstallEnv(env, "jsluice")
	if got := envGet(t, out, "CC"); got != cc {
		t.Fatalf("CC = %q; want override-dir gcc %q", got, cc)
	}
}

func TestWEGoInstallEnvNoPortableUnchanged(t *testing.T) {
	fc := newFakeCompiler(t)
	fc.probe.portableBins = []string{filepath.Join(t.TempDir(), "gone")}
	env := []string{"PATH=" + fc.path32Bin, "CGO_ENABLED=0"}
	if out := fc.probe.goInstallEnv(env, "jaeles"); !reflect.DeepEqual(out, env) {
		t.Fatalf("no portable compiler must preserve current behaviour:\n got %v\nwant %v", out, env)
	}
	// Non-Windows never rewires, even with a portable dir set.
	fc2 := newFakeCompiler(t)
	fc2.probe.goos = "linux"
	if out := fc2.probe.goInstallEnv(env, "jsleak"); !reflect.DeepEqual(out, env) {
		t.Fatalf("non-windows env must be unchanged:\n got %v\nwant %v", out, env)
	}
}

func TestWEInstallTimeoutForMethod(t *testing.T) {
	cases := map[string]time.Duration{
		"go":             15 * time.Minute,
		"pip":            3 * time.Minute,
		"github-release": 3 * time.Minute,
		"apt":            installTimeout,
		"unknown":        installTimeout,
	}
	for method, want := range cases {
		if got := installTimeoutForMethod(method); got != want {
			t.Errorf("installTimeoutForMethod(%q) = %s; want %s", method, got, want)
		}
	}
}

func TestWERepairInstallTimeout(t *testing.T) {
	cases := []struct {
		remaining time.Duration
		method    string
		want      time.Duration
		ok        bool
	}{
		// A fresh default pass grants a cold go install its
		// full method cap, not the pass budget.
		{DefaultRepairTimeout, "go", goInstallTimeout, true},
		{time.Hour, "go", goInstallTimeout, true},
		{time.Hour, "pip", pipInstallTimeout, true},
		// Pass deadline wins when sooner.
		{10 * time.Minute, "go", 10 * time.Minute, true},
		{2 * time.Minute, "pip", 2 * time.Minute, true},
		// Never start with <30s left; exactly 30s may start.
		{29 * time.Second, "go", 0, false},
		{0, "go", 0, false},
		{30 * time.Second, "go", 30 * time.Second, true},
	}
	for _, c := range cases {
		got, ok := repairInstallTimeout(c.remaining, c.method)
		if got != c.want || ok != c.ok {
			t.Errorf("repairInstallTimeout(%s, %q) = %s,%v; want %s,%v",
				c.remaining, c.method, got, ok, c.want, c.ok)
		}
	}
}

func TestWEDefaultRepairTimeoutFitsColdGoInstall(t *testing.T) {
	if DefaultRepairTimeout != 20*time.Minute {
		t.Fatalf("DefaultRepairTimeout = %s; want 20m (go cap 15m + 5m headroom)", DefaultRepairTimeout)
	}
	if DefaultRepairTimeout < goInstallTimeout+5*time.Minute {
		t.Fatalf("DefaultRepairTimeout=%s must contain one cold go install (%s) plus headroom",
			DefaultRepairTimeout, goInstallTimeout)
	}
	// The scan preflight budget is unchanged: it never does
	// network repairs and must never stall a scan.
	if FastRepairTimeout != 2*time.Minute {
		t.Fatalf("FastRepairTimeout = %s; want unchanged 2m", FastRepairTimeout)
	}
}
