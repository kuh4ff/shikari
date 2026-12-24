package tools

// Targeted tests for the non-go fresh-user fixes (audit
// all-tools-nongo-audit.md, 24 Dec 2026): pip ensurepip bootstrap,
// github-release checksum naming + version pins, git/node named
// prerequisites, apt Kali named-blocked, system binary installed.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func writeFakeExe(t *testing.T, dir, name, script string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// jq publishes sha256sum.txt — the old patterns (checksums*.txt,
// *.sha256) never matched it, so jq always installed unverified.
func TestFindChecksumsAssetJqSha256sum(t *testing.T) {
	assets := []githubAsset{
		{Name: "jq-linux-amd64"}, {Name: "jq-attestation.json"}, {Name: "sha256sum.txt"},
	}
	got := findChecksumsAssetFor(assets, "jq-linux-amd64")
	if got == nil || got.Name != "sha256sum.txt" {
		t.Fatalf("jq checksums asset = %+v; want sha256sum.txt", got)
	}
	// trivy's sigstore attestation must never be taken as checksums.
	assets = []githubAsset{
		{Name: "trivy_0.77.0_checksums.txt.sigstore.json"},
		{Name: "trivy_0.77.0_checksums.txt"},
		{Name: "trivy_0.77.0_Linux-64bit.tar.gz"},
	}
	got = findChecksumsAssetFor(assets, "trivy_0.77.0_Linux-64bit.tar.gz")
	if got == nil || got.Name != "trivy_0.77.0_checksums.txt" {
		t.Fatalf("trivy checksums asset = %+v; want checksums.txt, not sigstore", got)
	}
	// Exact sidecar wins over a generic file; SHA256SUMS counts.
	assets = []githubAsset{{Name: "SHA256SUMS"}, {Name: "tool.tar.gz.sha256"}, {Name: "tool.tar.gz"}}
	got = findChecksumsAssetFor(assets, "tool.tar.gz")
	if got == nil || got.Name != "tool.tar.gz.sha256" {
		t.Fatalf("sidecar preference = %+v; want tool.tar.gz.sha256", got)
	}
	if !isChecksumsAssetName("SHA256SUMS") || isChecksumsAssetName("checksums.txt.sig") {
		t.Fatal("SHA256SUMS must count, .sig must not")
	}
}

func TestChecksumForAssetForms(t *testing.T) {
	sum := strings.Repeat("a", 64)
	sums := parseChecksums([]byte(sum + "  ./jq-linux-amd64\n"))
	if v, ok := checksumForAsset(sums, "jq-linux-amd64"); !ok || v != sum {
		t.Fatalf("./-prefixed entry lookup = %q,%v", v, ok)
	}
	// Hash-only sidecar file.
	sums = parseChecksums([]byte(sum + "\n"))
	if v, ok := checksumForAsset(sums, "anything.tar.gz"); !ok || v != sum {
		t.Fatalf("hash-only sidecar lookup = %q,%v", v, ok)
	}
}

func TestReleaseAPIURLPinned(t *testing.T) {
	if got := releaseAPIURL("jqlang/jq", "jq-1.8.2"); got != "https://api.github.com/repos/jqlang/jq/releases/tags/jq-1.8.2" {
		t.Fatalf("pinned URL = %q", got)
	}
	if got := releaseAPIURL("jqlang/jq", ""); !strings.HasSuffix(got, "/releases/latest") {
		t.Fatalf("unpinned fallback URL = %q; want latest", got)
	}
}

// Every shipped github-release entry pins an exact tag (verified
// against the live GitHub API 24 Dec 2026), and its asset pattern
// matches that release's real linux asset name.
func TestCatalogGithubReleasePins(t *testing.T) {
	want := map[string]struct{ tag, linuxAsset string }{
		"x8":          {"v4.3.0", "x86_64-linux-x8.gz"},
		"feroxbuster": {"v2.14.0", "x86_64-linux-feroxbuster.tar.gz"},
		"jq":          {"jq-1.8.2", "jq-linux-amd64"},
		"gitleaks":    {"v8.30.1", "gitleaks_8.30.1_linux_x64.tar.gz"},
		"trivy":       {"v0.77.0", "trivy_0.77.0_Linux-64bit.tar.gz"},
		"findomain":   {"11.0.0", "findomain-linux.zip"},
		"titus":       {"v1.3.1", "titus-linux-amd64"},
	}
	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for i := range cat.Tools {
		tool := &cat.Tools[i]
		if tool.Method != "github-release" {
			continue
		}
		seen++
		w, ok := want[tool.Name]
		if !ok {
			t.Fatalf("github-release tool %q has no pin expectation — pin it and extend this test", tool.Name)
		}
		if tool.Version != w.tag {
			t.Errorf("%s version pin = %q; want %q", tool.Name, tool.Version, w.tag)
		}
		if runtime.GOOS == "linux" && !MatchAssetPattern(tool.AssetFor("linux"), w.linuxAsset) {
			t.Errorf("%s asset pattern %q does not match pinned release asset %q", tool.Name, tool.AssetFor("linux"), w.linuxAsset)
		}
	}
	if seen != len(want) {
		t.Fatalf("github-release entries = %d; want %d", seen, len(want))
	}
}

func TestCatalogRejectsLatestPin(t *testing.T) {
	data := []byte(`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"latest","platforms":["linux/amd64"]}]}`)
	if _, err := parseCatalog(data); err == nil || !strings.Contains(err.Error(), "exact release tag") {
		t.Fatalf("version=latest must be refused, got %v", err)
	}
}

// pip bootstrap: pip module absent, ensurepip --user fixes it,
// no sudo anywhere in the route.
func TestEnsurePipBootstrapsViaEnsurepip(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake python is a shell script")
	}
	dir := t.TempDir()
	t.Setenv(BundledDirEnv, filepath.Join(dir, "bundled"))
	py := writeFakeExe(t, dir, "python3", `#!/bin/sh
d=$(dirname "$0")
if [ "$1" = "-m" ] && [ "$2" = "pip" ]; then
  if [ -f "$d/pip-ok" ]; then echo "pip 24.0"; exit 0; fi
  echo "No module named pip" >&2; exit 1
fi
if [ "$1" = "-m" ] && [ "$2" = "ensurepip" ]; then
  echo "$@" >> "$d/calls"; touch "$d/pip-ok"; exit 0
fi
exit 1
`)
	argv, note, err := ensurePip(context.Background(), []string{py})
	if err != nil {
		t.Fatal(err)
	}
	if len(argv) != 1 || argv[0] != py {
		t.Fatalf("pip argv = %v; want the same interpreter", argv)
	}
	if !strings.Contains(note, "ensurepip --upgrade --user") || !strings.Contains(note, "no sudo") {
		t.Fatalf("note must name the root-free route, got %q", note)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if !strings.Contains(string(calls), "--user") || strings.Contains(string(calls), "sudo") {
		t.Fatalf("ensurepip calls = %q; want --user, never sudo", calls)
	}
}

// Debian-style dead end: ensurepip disabled + venv unavailable is
// a named error (admin package named), never a sudo attempt.
func TestEnsurePipNamedFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake python is a shell script")
	}
	dir := t.TempDir()
	t.Setenv(BundledDirEnv, filepath.Join(dir, "bundled"))
	py := writeFakeExe(t, dir, "python3", `#!/bin/sh
echo "ensurepip is disabled in Debian/Ubuntu for the system python" >&2
exit 1
`)
	_, _, err := ensurePip(context.Background(), []string{py})
	if err == nil {
		t.Fatal("want named pip bootstrap failure")
	}
	for _, want := range []string{"pip module missing", "python3-pip", "never runs sudo", "ensurepip"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q missing %q", err, want)
		}
	}
}

func TestRequireGitNamedMissing(t *testing.T) {
	t.Setenv(BundledDirEnv, t.TempDir())
	t.Setenv("PATH", t.TempDir())
	_, err := requireGit("corsy")
	if err == nil {
		t.Fatal("want named git prerequisite error")
	}
	for _, want := range []string{"BLOCKED (named prerequisite)", "git binary not found", "corsy", "never runs sudo"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q missing %q", err, want)
		}
	}
	// installGit surfaces the same named error before any clone.
	entry := &Tool{Name: "corsy", Binary: "corsy", Method: "git", Package: "https://example.invalid/corsy", Commit: strings.Repeat("a", 40), Entry: "corsy.py"}
	if _, err := installGit(context.Background(), entry); err == nil || !strings.Contains(err.Error(), "git binary not found") {
		t.Fatalf("installGit without git = %v; want named prerequisite", err)
	}
}

func TestRequireNodeNpmNamed(t *testing.T) {
	empty := t.TempDir()
	t.Setenv("PATH", empty)
	_, _, err := requireNodeNpm("retire", "retire@6.1.3")
	if err == nil {
		t.Fatal("want named node/npm error")
	}
	for _, want := range []string{"BLOCKED (named prerequisite)", "node and npm not found", "retire@6.1.3", "never runs sudo"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q missing %q", err, want)
		}
	}
	// node present, npm missing: only npm is named.
	if runtime.GOOS != "windows" {
		writeFakeExe(t, empty, "node", "#!/bin/sh\necho v22.0.0\n")
		_, _, err = requireNodeNpm("retire", "retire@6.1.3")
		if err == nil || !strings.Contains(err.Error(), "npm not found") || strings.Contains(err.Error(), "node and npm") {
			t.Fatalf("node-only error = %v; want npm named alone", err)
		}
	}
	// installNpm surfaces it before touching disk/network
	// (tarball route opted out; the route itself is covered in
	// kali_node_lane_test.go).
	t.Setenv("PATH", t.TempDir())
	t.Setenv("SHIKARI_DISABLE_NODE_TARBALL", "1")
	entry := &Tool{Name: "retire", Binary: "retire", Method: "npm", Package: "retire@6.1.3"}
	if _, err := installNpm(context.Background(), entry); err == nil || !strings.Contains(err.Error(), "named prerequisite") {
		t.Fatalf("installNpm without node = %v; want named prerequisite", err)
	}
}

func TestFindPythonLinuxNamedError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("linux wording")
	}
	t.Setenv("PATH", t.TempDir())
	_, _, err := findPython()
	if err == nil {
		t.Fatal("want python prerequisite error")
	}
	for _, want := range []string{"python3 not found", "python3-pip", "never runs sudo"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q missing %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "python.exe") {
		t.Fatalf("linux error must not carry Windows wording: %v", err)
	}
}

func TestKaliSourceSubsetExact(t *testing.T) {
	if len(kaliSourceAptPackages) != 16 {
		t.Fatalf("Kali-source subset = %d packages; want the audited 16", len(kaliSourceAptPackages))
	}
	for _, pkg := range []string{"wpscan", "metasploit-framework", "burpsuite", "cloud-enum", "massdns", "ghidra"} {
		if !IsKaliSourceAptPackage(pkg) {
			t.Errorf("%s must be in the Kali-source subset", pkg)
		}
	}
	// hashcat/nmap/curl are Ubuntu-mainstream: normal apt lane.
	for _, pkg := range []string{"hashcat", "nmap", "curl", "git"} {
		if IsKaliSourceAptPackage(pkg) {
			t.Errorf("%s must NOT be Kali-blocked", pkg)
		}
	}
}

// Kali package absent from sources + non-root: named-blocked,
// apt-get update is NEVER attempted, sudo never invoked.
func TestAptKaliNamedBlockedNoUpdate(t *testing.T) {
	// Home-dir apt route opted out: the named-blocked system
	// path is what remains (route covered in
	// kali_node_lane_test.go).
	t.Setenv("SHIKARI_DISABLE_KALI_HOME_APT", "1")
	oldEuid, oldClosure, oldDownload, oldUpdate := aptEuid, aptDepClosureFn, aptDownloadPkgsFn, runAptUpdate
	defer func() {
		aptEuid, aptDepClosureFn, aptDownloadPkgsFn, runAptUpdate = oldEuid, oldClosure, oldDownload, oldUpdate
	}()
	aptEuid = func() int { return 1000 }
	aptDepClosureFn = func(pkg string) ([]string, error) { return []string{pkg}, nil }
	aptDownloadPkgsFn = func(pkgs []string, cacheDir string) ([]string, error) {
		return nil, fmt.Errorf("apt-get download %s failed: E: Unable to locate package %s", pkgs[0], pkgs[0])
	}
	updates := 0
	runAptUpdate = func(ctx context.Context) error { updates++; return nil }

	_, err := downloadAptClosure("wpscan", t.TempDir())
	if err == nil {
		t.Fatal("want Kali named-blocked error")
	}
	for _, want := range []string{"BLOCKED (named)", "Kali-source package", "wpscan", "never runs sudo", "counted as installed"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q missing %q", err, want)
		}
	}
	if updates != 0 {
		t.Fatalf("apt-get update attempted %d times as non-root; want 0", updates)
	}
	// Generic package, same gate, generic wording.
	_, err = downloadAptClosure("nmap", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "BLOCKED (named)") || strings.Contains(err.Error(), "Kali-source") {
		t.Fatalf("generic apt block = %v", err)
	}
	if updates != 0 {
		t.Fatalf("apt-get update attempted for generic package; want 0")
	}
	// No apt-get at all (non-Debian): named, not a bare exec tail.
	aptDownloadPkgsFn = func(pkgs []string, cacheDir string) ([]string, error) {
		return nil, fmt.Errorf("system tool %q not found (checked PATH, /usr/bin, /bin, /usr/sbin, /sbin)", "apt-get")
	}
	_, err = downloadAptClosure("nmap", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "Debian-family") || !strings.Contains(err.Error(), "never runs sudo") {
		t.Fatalf("missing apt-get error = %v; want named Debian-family block", err)
	}
}

// A working system binary counts as installed: no apt closure
// re-download for a curl that already runs.
func TestSystemBinaryCountsInstalled(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("curl is linux-only in the catalog")
	}
	bundled := t.TempDir()
	sysDir := t.TempDir()
	fake := writeFakeExe(t, sysDir, "curl", "#!/bin/sh\necho 'curl 8.5.0 (x86_64-pc-linux-gnu)'\n")
	t.Setenv(BundledDirEnv, bundled)
	t.Setenv("SHIKARI_TOOLS_DIR", sysDir)
	t.Setenv("PATH", t.TempDir())
	res, err := Install("curl")
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "already installed" || res.Path != fake {
		t.Fatalf("Install(curl) = %+v; want already installed at %s", res, fake)
	}
	if !strings.Contains(res.Note, "working system binary") || !strings.Contains(res.Note, "counted as installed") {
		t.Fatalf("note must name the system-binary route, got %q", res.Note)
	}
}

// Venv fallback: ensurepip disabled on the system python, but
// `python -m venv` works — pip comes from the private venv,
// still root-free.
func TestEnsurePipVenvFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake python is a shell script")
	}
	dir := t.TempDir()
	bundled := filepath.Join(dir, "bundled")
	t.Setenv(BundledDirEnv, bundled)
	py := writeFakeExe(t, dir, "python3", `#!/bin/sh
if [ "$1" = "-m" ] && [ "$2" = "venv" ]; then
  mkdir -p "$3/bin"
  printf '#!/bin/sh\necho "pip 24.0"\n' > "$3/bin/python"
  chmod +x "$3/bin/python"
  exit 0
fi
echo "ensurepip is disabled" >&2
exit 1
`)
	argv, note, err := ensurePip(context.Background(), []string{py})
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(bundled, ".pip-venv", "bin", "python")
	if len(argv) != 1 || argv[0] != want {
		t.Fatalf("pip argv = %v; want venv python %s", argv, want)
	}
	if !strings.Contains(note, "private venv") || !strings.Contains(note, "no sudo") {
		t.Fatalf("note must name the venv route, got %q", note)
	}
}
