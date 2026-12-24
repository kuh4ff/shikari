package tools

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func writeFakeBinary(t *testing.T, dir, name, script string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// writeFakePE writes a minimal fake Windows PE (MZ magic + padding)
// so the fixture is a binary Resolve accepts on Windows (audit P0).
func writeFakePE(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	content := append([]byte("MZ"), make([]byte, 126)...)
	if err := os.WriteFile(p, content, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// writeFakeELF writes a Linux ELF magic header — a file Resolve must
// refuse on Windows (audit P0).
func writeFakeELF(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	content := append([]byte{0x7f, 'E', 'L', 'F'}, make([]byte, 124)...)
	if err := os.WriteFile(p, content, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// Bundled dir beats PATH: the same binary in both places must
// resolve to the bundled one. This is the fresh-dir fix.
func TestResolveBundledBeatsPATH(t *testing.T) {
	bundled := t.TempDir()
	pathDir := t.TempDir()
	writeFakePE(t, bundled, "mytool")
	writeFakePE(t, pathDir, "mytool")
	t.Setenv(BundledDirEnv, bundled)
	t.Setenv("PATH", pathDir)
	t.Setenv("SHIKARI_TOOLS_DIR", "")
	t.Setenv("HOME", t.TempDir()) // keep ~/workspace/bin, ~/bin out of it

	p, src, ok := Resolve("mytool")
	if !ok {
		t.Fatal("want mytool to resolve")
	}
	if src != SourceBundled {
		t.Fatalf("want source %q, got %q", SourceBundled, src)
	}
	if p != filepath.Join(bundled, "mytool") {
		t.Fatalf("want bundled path, got %q", p)
	}
}

func TestResolveToolsDirFallback(t *testing.T) {
	toolsDir := t.TempDir()
	fake := writeFakePE(t, toolsDir, "katana")
	t.Setenv(BundledDirEnv, t.TempDir()) // empty bundled dir
	t.Setenv("SHIKARI_TOOLS_DIR", toolsDir)
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	p, src, ok := Resolve("katana")
	if !ok || p != fake {
		t.Fatalf("want %q, got %q, %v", fake, p, ok)
	}
	if src != SourceToolsDir {
		t.Fatalf("want source %q, got %q", SourceToolsDir, src)
	}
}

func TestResolveMissing(t *testing.T) {
	t.Setenv(BundledDirEnv, t.TempDir())
	t.Setenv("SHIKARI_TOOLS_DIR", "")
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	if _, _, ok := Resolve("definitely-not-a-tool"); ok {
		t.Fatal("want missing tool to stay missing")
	}
}

func TestResolutionOrderBundledFirst(t *testing.T) {
	bundled := t.TempDir()
	t.Setenv(BundledDirEnv, bundled)
	order := ResolutionOrder()
	if len(order) == 0 || order[0] != bundled {
		t.Fatalf("want bundled dir %q first in %v", bundled, order)
	}
	if order[len(order)-1] != "$PATH" {
		t.Fatalf("want $PATH last in %v", order)
	}
}

func TestBundledDirEnvOverride(t *testing.T) {
	d := t.TempDir()
	t.Setenv(BundledDirEnv, d)
	if got := BundledDir(); got != d {
		t.Fatalf("want %q, got %q", d, got)
	}
}

func TestMissingNoteNamesBundledDir(t *testing.T) {
	d := t.TempDir()
	t.Setenv(BundledDirEnv, d)
	if n := MissingNote(); !strings.Contains(n, d) {
		t.Fatalf("want missing note to name bundled dir %q, got %q", d, n)
	}
}

// Audit P0: on Windows the .exe must win over a bare Linux ELF with
// the same name, and a bare ELF (or a non-PE .exe) alone must not
// resolve at all. A .bat launcher must still resolve (it is a script).
func TestResolvePrefersExeOverBare(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only resolution order")
	}
	bundled := t.TempDir()
	writeFakeELF(t, bundled, "p0tool")
	exe := writeFakePE(t, bundled, "p0tool.exe")
	t.Setenv(BundledDirEnv, bundled)
	t.Setenv("SHIKARI_TOOLS_DIR", "")
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	p, src, ok := Resolve("p0tool")
	if !ok {
		t.Fatal("want p0tool to resolve")
	}
	if p != exe {
		t.Fatalf("want the .exe %q, got %q", exe, p)
	}
	if src != SourceBundled {
		t.Fatalf("want source %q, got %q", SourceBundled, src)
	}
}

func TestResolveRejectsBareELF(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only resolution order")
	}
	bundled := t.TempDir()
	writeFakeELF(t, bundled, "p0tool")
	t.Setenv(BundledDirEnv, bundled)
	t.Setenv("SHIKARI_TOOLS_DIR", "")
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	if _, _, ok := Resolve("p0tool"); ok {
		t.Fatal("want a bare ELF to stay unresolved on Windows")
	}
}

func TestResolveRejectsFakeExe(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only resolution order")
	}
	bundled := t.TempDir()
	// A .exe that is really an ELF is not a Windows binary.
	writeFakeELF(t, bundled, "p0tool.exe")
	t.Setenv(BundledDirEnv, bundled)
	t.Setenv("SHIKARI_TOOLS_DIR", "")
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	if _, _, ok := Resolve("p0tool"); ok {
		t.Fatal("want a non-PE .exe to stay unresolved on Windows")
	}
}

func TestResolveBatLauncher(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only resolution order")
	}
	bundled := t.TempDir()
	bat := writeFakeBinary(t, bundled, "p0tool.bat", "@echo off\r\necho p0tool\r\n")
	t.Setenv(BundledDirEnv, bundled)
	t.Setenv("SHIKARI_TOOLS_DIR", "")
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	p, src, ok := Resolve("p0tool")
	if !ok || p != bat {
		t.Fatalf("want the .bat %q, got %q, %v", bat, p, ok)
	}
	if src != SourceBundled {
		t.Fatalf("want source %q, got %q", SourceBundled, src)
	}
}

// Fix wave lane B (18 Dec 2026): src-bin resolution truth. The
// exe-relative sibling derivation must require the go.mod
// source-tree marker, so an installed user never searches a
// wrong path; the census buckets must reconcile exactly.
func TestSrcBinFromExeDirRequiresSourceMarker(t *testing.T) {
	root := t.TempDir()
	dist := filepath.Join(root, "dist")
	srcBin := filepath.Join(root, "shikari-src", "bin")
	if err := os.MkdirAll(dist, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(srcBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := srcBinFromExeDir(dist); got != "" {
		t.Fatalf("no go.mod marker: want \"\", got %q", got)
	}
	if err := os.WriteFile(filepath.Join(root, "shikari-src", "go.mod"),
		[]byte("module shikari\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := srcBinFromExeDir(dist); got != srcBin {
		t.Fatalf("want %q, got %q", srcBin, got)
	}
}

func TestCensusResolveReconciles(t *testing.T) {
	c, err := CensusResolve()
	if err != nil {
		t.Fatal(err)
	}
	if c.Total != 152 {
		t.Fatalf("catalog total = %d, want 152", c.Total)
	}
	sum := c.Installed + c.SrcOnly + c.Missing + c.LinuxOnly
	if sum != c.Total {
		t.Fatalf("census does not reconcile: installed %d + src-only %d + missing %d + linux-only %d = %d, want %d",
			c.Installed, c.SrcOnly, c.Missing, c.LinuxOnly, sum, c.Total)
	}
	if len(c.SrcOnlyNames) != c.SrcOnly || len(c.MissingNames) != c.Missing {
		t.Fatalf("census names out of sync: %+v", c)
	}
	t.Logf("census installed=%d src-only=%d missing=%d linux-only=%d missingNames=%v",
		c.Installed, c.SrcOnly, c.Missing, c.LinuxOnly, c.MissingNames)
}
