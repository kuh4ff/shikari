package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeAptPrefix builds a temp apt-root with a fake binary at
// usr/bin/<binary> that prints its argv and LD_LIBRARY_PATH,
// plus a lib dir. It returns root, bundled dir (sibling bin/)
// and a cleanup that restores env.
func fakeAptPrefix(t *testing.T, binary string) (root, bundled string) {
	t.Helper()
	base := t.TempDir()
	root = filepath.Join(base, ".apt-root")
	bundled = filepath.Join(base, "bin")
	binDir := filepath.Join(root, "usr", "bin")
	libDir := filepath.Join(root, "usr", "lib", "x86_64-linux-gnu")
	for _, d := range []string{binDir, libDir, bundled} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script := "#!/bin/sh\necho \"FAKEBIN args=$* ldpath=$LD_LIBRARY_PATH\"\n"
	if err := os.WriteFile(filepath.Join(binDir, binary), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv(BundledDirEnv, bundled)
	t.Setenv(AptRootEnv, root)
	t.Setenv(AptCacheEnv, filepath.Join(base, ".apt-cache"))
	return root, bundled
}

// apt's "not in the sources" comes in several phrasings
// (unknown package, installed package with no downloadable
// source, listed package with no candidate) — all three must
// trigger the restore + update retry, not a bare failure.
func TestAptSourceMissing(t *testing.T) {
	for _, s := range []string{
		"E: Unable to locate package foo",
		"E: Can't find a source to download version '1.0' of 'foo:amd64'",
		"E: Package 'foo' has no installation candidate",
	} {
		if !aptSourceMissing(fmt.Errorf("apt-get download foo failed: %s", s)) {
			t.Fatalf("aptSourceMissing(%q) = false; want true", s)
		}
	}
	if aptSourceMissing(fmt.Errorf("network unreachable")) {
		t.Fatal("aptSourceMissing(network error) = true; want false")
	}
}

func TestFindAptBinary(t *testing.T) {
	root, _ := fakeAptPrefix(t, "dig")
	if rel, ok := findAptBinary(root, "dig"); !ok || rel != filepath.Join("usr", "bin", "dig") {
		t.Fatalf("findAptBinary = %q, %v; want usr/bin/dig, true", rel, ok)
	}
	if _, ok := findAptBinary(root, "nope"); ok {
		t.Fatal("findAptBinary found a binary that does not exist")
	}
}

// findAptBinary must follow the update-alternatives pattern:
// netcat ships /usr/bin/nc.traditional and the plain `nc` is a
// symlink created by postinst, which dpkg-deb -x never runs.
func TestFindAptBinaryAlternatives(t *testing.T) {
	root := t.TempDir()
	mk := func(name string) {
		p := filepath.Join(root, "usr", "bin", name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\necho fake\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mk("nc.traditional")
	if rel, ok := findAptBinary(root, "nc"); !ok || rel != filepath.Join("usr", "bin", "nc.traditional") {
		t.Fatalf("findAptBinary(nc) = %q, %v; want usr/bin/nc.traditional, true", rel, ok)
	}
	// Ambiguous: both variants present — .traditional wins.
	mk("nc.openbsd")
	if rel, ok := findAptBinary(root, "nc"); !ok || rel != filepath.Join("usr", "bin", "nc.traditional") {
		t.Fatalf("findAptBinary(nc, ambiguous) = %q, %v; want usr/bin/nc.traditional, true", rel, ok)
	}
}

func TestExistingAptLibDirs(t *testing.T) {
	root, _ := fakeAptPrefix(t, "dig")
	got := existingAptLibDirs(root)
	// Both exist: MkdirAll created usr/lib as the parent of
	// usr/lib/x86_64-linux-gnu. Order follows aptLibDirs.
	want := []string{"usr/lib/x86_64-linux-gnu", "usr/lib"}
	if len(got) != len(want) {
		t.Fatalf("existingAptLibDirs = %v; want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("existingAptLibDirs = %v; want %v", got, want)
		}
	}
}

func TestWriteAptLauncher(t *testing.T) {
	root, bundled := fakeAptPrefix(t, "dig")
	entry := &Tool{Name: "dig", Method: "apt", Package: "dnsutils", Binary: "dig"}
	dest, err := writeAptLauncher(entry, filepath.Join("usr", "bin", "dig"))
	if err != nil {
		t.Fatal(err)
	}
	if dest != filepath.Join(bundled, "dig") {
		t.Fatalf("launcher path = %q; want %q", dest, filepath.Join(bundled, "dig"))
	}
	data, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, ".apt-root") || !strings.Contains(text, "LD_LIBRARY_PATH") {
		t.Fatalf("launcher missing .apt-root/LD_LIBRARY_PATH:\n%s", text)
	}
	// The launcher must actually run the extracted binary with
	// the prefix lib dir on LD_LIBRARY_PATH. The launcher is a
	// POSIX shell script, so the execution check is Unix-only;
	// on Windows apt tools are linux-only and never execute.
	// (plan/81)
	if runtime.GOOS == "windows" {
		return
	}
	cmd := exec.Command(dest, "--version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("launcher run failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "FAKEBIN") {
		t.Fatalf("launcher output = %q; want FAKEBIN marker", out)
	}
	if !strings.Contains(string(out), "usr/lib/x86_64-linux-gnu") {
		t.Fatalf("launcher did not put the prefix lib dir on LD_LIBRARY_PATH: %q", out)
	}
	_ = root
}

func TestWriteAptLauncherDataEnv(t *testing.T) {
	_, _ = fakeAptPrefix(t, "nmap")
	entry := &Tool{Name: "nmap", Method: "apt", Package: "nmap", Binary: "nmap"}
	dest, err := writeAptLauncher(entry, filepath.Join("usr", "bin", "nmap"))
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(dest)
	if !strings.Contains(string(data), "NMAPDIR=") {
		t.Fatalf("nmap launcher missing NMAPDIR override:\n%s", data)
	}
}

func TestDebInfoFor(t *testing.T) {
	dir := t.TempDir()
	f := "whois_5.5.22_amd64.deb"
	if err := os.WriteFile(filepath.Join(dir, f), []byte("fake-deb-content"), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := debInfoFor(dir, f)
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != "whois" || info.Version != "5.5.22" || info.File != f || info.Size != 16 {
		t.Fatalf("debInfoFor = %+v; want name=whois version=5.5.22 file=%s size=16", info, f)
	}
	if len(info.SHA256) != 64 {
		t.Fatalf("debInfoFor sha256 = %q; want 64 hex chars", info.SHA256)
	}
}

func TestEnsureAptSources(t *testing.T) {
	base := t.TempDir()
	srcDir := filepath.Join(base, "apt-sources")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	listContent := "deb https://example.invalid/kali kali-rolling main\n"
	if err := os.WriteFile(filepath.Join(srcDir, "kali-rolling.list"), []byte(listContent), 0o644); err != nil {
		t.Fatal(err)
	}
	sum, err := sha256File(filepath.Join(srcDir, "kali-rolling.list"))
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(base, "etc", "kali-rolling.list")
	record := `{"version":1,"sources":[{"file":"kali-rolling.list","dest":` + quoteJSON(dest) + `,"sha256":` + quoteJSON(sum) + `}]}`
	if err := os.WriteFile(filepath.Join(base, "apt-sources.json"), []byte(record), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(AptSourcesEnv, srcDir)
	// Point the record lookup at the temp dir: the record is
	// read from <sources-dir>/../apt-sources.json.
	updates := 0
	old := runAptUpdate
	runAptUpdate = func(ctx context.Context) error { updates++; return nil }
	defer func() { runAptUpdate = old }()

	// Dest missing: restore + one update.
	restored, err := ensureAptSources()
	if err != nil {
		t.Fatal(err)
	}
	if !restored || updates != 1 {
		t.Fatalf("ensureAptSources = restored=%v updates=%d; want true, 1", restored, updates)
	}
	data, err := os.ReadFile(dest)
	if err != nil || string(data) != listContent {
		t.Fatalf("restored file = %q err=%v; want the recorded content", data, err)
	}
	// Dest present: nothing to do, no update.
	restored, err = ensureAptSources()
	if err != nil || restored || updates != 1 {
		t.Fatalf("second ensureAptSources = restored=%v updates=%d err=%v; want false, 1, nil", restored, updates, err)
	}
	// Tampered copy: loud refusal.
	if err := os.WriteFile(filepath.Join(srcDir, "kali-rolling.list"), []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(dest); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureAptSources(); err == nil || !strings.Contains(err.Error(), "refusing to restore") {
		t.Fatalf("tampered copy must fail loudly: err=%v", err)
	}
}

func quoteJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestAptRootDirDefault(t *testing.T) {
	base := t.TempDir()
	bundled := filepath.Join(base, "bin")
	t.Setenv(BundledDirEnv, bundled)
	// No APT_ROOT override: default is next to the bundled dir.
	if got := AptRootDir(); got != filepath.Join(base, ".apt-root") {
		t.Fatalf("AptRootDir = %q; want %q", got, filepath.Join(base, ".apt-root"))
	}
	if got := AptCacheDir(); got != filepath.Join(base, ".apt-cache") {
		t.Fatalf("AptCacheDir = %q; want %q", got, filepath.Join(base, ".apt-cache"))
	}
	// NEXT24: manifest lives INSIDE the bundled dir, not in a
	// sibling tools/ dir outside the override.
	if got := ManifestPath(); got != filepath.Join(bundled, "installed.json") {
		t.Fatalf("ManifestPath = %q; want %q", got, filepath.Join(bundled, "installed.json"))
	}
}
