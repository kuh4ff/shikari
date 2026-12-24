package tools

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Wave-2 Worker S catalog accuracy: entries proven wrong against
// upstream (x8 is Rust, not Go; trivy/findomain/hadolint publish
// Windows assets; proxychains-ng package/binary is proxychains4;
// testssl binary is testssl.sh).
func TestWave2SCatalogEntries(t *testing.T) {
	c, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	x8 := c.ByName("x8")
	if x8 == nil || x8.Method != "github-release" || x8.Repo != "Sh1Yo/x8" {
		t.Fatalf("x8 must be github-release Sh1Yo/x8 (Rust tool), got %+v", x8)
	}
	if x8.SupportsOS("darwin", "arm64") {
		t.Errorf("x8 has no macOS binary; darwin/arm64 must not be claimed")
	}
	for _, name := range []string{"trivy", "findomain"} {
		e := c.ByName(name)
		if e == nil || !e.SupportsOS("windows", "amd64") {
			t.Errorf("%s publishes a Windows release asset; catalog must not call it linux-only: %+v", name, e)
		}
		if e == nil || !e.SupportsOS("linux", "amd64") {
			t.Errorf("%s must keep linux/amd64 support: %+v", name, e)
		}
	}
	if e := c.ByName("testssl"); e == nil || e.Binary != "testssl.sh" {
		t.Errorf("testssl binary must be testssl.sh, got %+v", e)
	}
	linuxOnly := 0
	for i := range c.Tools {
		if !c.Tools[i].SupportsOS("windows", "amd64") {
			linuxOnly++
		}
	}
	// Batch05 census-drift fix: 132 apt entries are linux-only
	// (sqlmap + one more moved to Windows-capable after this
	// test was written; platform_test already expects 132).
	// Run-2 Lane D catalog fix: jq + httpie gained windows/amd64.
	if linuxOnly != 47 {
		t.Errorf("linux-only count = %d, want 47 (delete-catalog)", linuxOnly)
	}
}

// A stale SHIKARI_TOOLS_CATALOG override (the loose pre-plan/82
// copy) must be named, never silently trusted over the embedded
// catalog.
func TestWave2SCatalogStalenessWarning(t *testing.T) {
	p := writeCatalog(t, `{"version":1,"generated":"2026-11-22","sources":[],"tools":[`+validEntry+`]}`)
	t.Setenv("SHIKARI_TOOLS_CATALOG", p)
	w := CatalogStalenessWarning()
	if !strings.Contains(w, "differs from the embedded catalog") || !strings.Contains(w, p) {
		t.Fatalf("want staleness warning naming override path, got %q", w)
	}
	t.Setenv("SHIKARI_TOOLS_CATALOG", "")
	if w := CatalogStalenessWarning(); w != "" {
		t.Fatalf("no override must mean no warning, got %q", w)
	}
}

// github-release downloads land in extension-less temp files; the
// extractor must still recognise .gz single-binary assets (x8
// linux) by the asset name, not the temp path.
func TestWave2SExtractGzipSingleBinary(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "shikari-tool-123456")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	if _, err := gz.Write([]byte("fake-binary")); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	dest, err := extractBinaryAs(archive, "x86_64-linux-x8.gz", "x8", dir)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(dest)
	if err != nil || string(data) != "fake-binary" {
		t.Fatalf("extracted %q err=%v, want decompressed binary", data, err)
	}
	if runtime.GOOS == "windows" && !strings.HasSuffix(dest, ".exe") {
		t.Fatalf("windows dest must end .exe, got %s", dest)
	}
}

// Merge must not erase the recorded version with the scan's
// always-empty one.
func TestWave2SMergePreservesVersion(t *testing.T) {
	recorded := &Manifest{Tools: []ManifestEntry{{Name: "subfinder", Path: "old", Version: "v2.6.0"}}}
	scanned := &Manifest{Tools: []ManifestEntry{{Name: "subfinder", Path: "new", Version: ""}}}
	out := MergeManifest(recorded, scanned)
	if out.Tools[0].Version != "v2.6.0" || out.Tools[0].Path != "new" {
		t.Fatalf("merge = %+v, want version preserved and path updated", out.Tools[0])
	}
}

// A linux-only manifest entry whose native Windows copy vanished
// is deferred with guidance, never a doomed apt install attempt.
func TestWave2SRepairLinuxOnlyDeferred(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only scenario")
	}
	dir := t.TempDir()
	t.Setenv(BundledDirEnv, filepath.Join(dir, "bundled"))
	t.Setenv("SHIKARI_TOOLS_DIR", "")
	t.Setenv("PATH", "")
	manifest := filepath.Join(dir, "installed.json")
	t.Setenv(ManifestEnv, manifest)
	m := &Manifest{Version: ManifestVersion, Tools: []ManifestEntry{
		{Name: "nmap", Method: "apt", Binary: "nmap", Package: "nmap", Path: filepath.Join(dir, "gone", "nmap.exe")},
	}}
	if err := SaveManifest(m); err != nil {
		t.Fatal(err)
	}
	called := false
	rep, err := Repair(RepairOptions{InstallFunc: func(string) (*InstallResult, error) {
		called = true
		return nil, errTest
	}})
	if err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("repair must not attempt install for a linux-only entry on windows")
	}
	if rep.Deferred != 1 || rep.Failed != 0 {
		t.Fatalf("repair = %+v, want 1 deferred 0 failed", rep)
	}
	if len(rep.Outcomes) != 1 || !strings.Contains(rep.Outcomes[0].Detail, "linux-only") {
		t.Fatalf("outcome must explain linux-only deferral: %+v", rep.Outcomes)
	}
}

var errTest = &testError{"stub"}

type testError struct{ s string }

func (e *testError) Error() string { return e.s }

// Missing-tool guidance must name the install command.
func TestWave2SMissingNoteGuidesInstall(t *testing.T) {
	t.Setenv(BundledDirEnv, t.TempDir())
	t.Setenv("SHIKARI_TOOLS_DIR", "")
	t.Setenv("PATH", t.TempDir())
	res := VerifyTool("x8")
	if res.OK {
		t.Skip("x8 unexpectedly installed")
	}
	if !strings.Contains(res.Error, "shikari tools install x8") {
		t.Fatalf("missing x8 error must guide install, got %q", res.Error)
	}
}

// kxss is a stdin filter: silent exit 0 on EOF is healthy, not
// broken. The catalog probe field drives this.
func TestWave2SKxssStdinProbe(t *testing.T) {
	c, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	if e := c.ByName("kxss"); e == nil || e.Probe != "stdin" {
		t.Fatalf("kxss catalog probe must be stdin, got %+v", e)
	}
}
