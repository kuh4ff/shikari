package tools

// Lane KALI+RETIRE (24 Dec 2026): home-dir apt state for the
// Kali subset + pinned per-user Node tarball for retire.
// Hermetic: no real apt update, no real node download.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestKaliEmbeddedKeyringPin(t *testing.T) {
	sum := sha256.Sum256(kaliArchiveKeyring)
	if hex.EncodeToString(sum[:]) != kaliArchiveKeyringSHA256 {
		t.Fatalf("embedded keyring sha %s != pin %s", hex.EncodeToString(sum[:]), kaliArchiveKeyringSHA256)
	}
	if len(kaliArchiveKeyring) < 500 {
		t.Fatalf("embedded keyring suspiciously small: %d bytes", len(kaliArchiveKeyring))
	}
}

func TestKaliHomeAptStateSetup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux lane")
	}
	state := filepath.Join(t.TempDir(), ".apt-state-kali")
	t.Setenv(KaliAptStateEnv, state)
	got, err := setupKaliHomeAptState()
	if err != nil {
		t.Fatal(err)
	}
	if got != state {
		t.Fatalf("state = %s, want %s", got, state)
	}
	kaliList, err := os.ReadFile(filepath.Join(state, "sources.list.d", "shikari-kali.list"))
	if err != nil {
		t.Fatal(err)
	}
	wantSignedBy := "signed-by=" + filepath.Join(state, "kali-archive-keyring.gpg")
	if !strings.Contains(string(kaliList), wantSignedBy) ||
		!strings.Contains(string(kaliList), "https://http.kali.org/kali kali-rolling") {
		t.Fatalf("kali.list = %q, want %q + kali-rolling", kaliList, wantSignedBy)
	}
	prefs, err := os.ReadFile(filepath.Join(state, "preferences"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(prefs), "Pin: release a=kali-rolling") ||
		!strings.Contains(string(prefs), "Pin-Priority: 100") {
		t.Fatalf("preferences = %q, want kali pin 100", prefs)
	}
	for _, sub := range []string{"lists/partial", "cache/archives/partial"} {
		if st, err := os.Stat(filepath.Join(state, sub)); err != nil || !st.IsDir() {
			t.Fatalf("missing state subdir %s", sub)
		}
	}
	opts := strings.Join(kaliHomeAptOpts(state), " ")
	for _, want := range []string{
		"Dir::State::lists=" + filepath.Join(state, "lists"),
		"Dir::Cache=" + filepath.Join(state, "cache"),
		"Dir::Etc::sourceparts=" + filepath.Join(state, "sources.list.d"),
		"APT::Sandbox::User=",
		"Acquire::Languages=none",
	} {
		if !strings.Contains(opts, want) {
			t.Errorf("opts missing %q: %s", want, opts)
		}
	}
	if strings.Contains(opts, "/etc/apt") || strings.Contains(opts, "/var/lib/apt") {
		t.Errorf("opts must never point at system apt state: %s", opts)
	}
	// No copied system source may mention Kali (the embedded
	// keyring line is the only Kali entry).
	ents, _ := os.ReadDir(filepath.Join(state, "sources.list.d"))
	for _, e := range ents {
		if e.Name() == "shikari-kali.list" {
			continue
		}
		data, _ := os.ReadFile(filepath.Join(state, "sources.list.d", e.Name()))
		if strings.Contains(strings.ToLower(string(data)), "kali") {
			t.Errorf("copied system source %s mentions kali", e.Name())
		}
	}
}

// Kali-subset packages route to the home-dir download seam;
// opt-out falls back to the system route (named-blocked).
func TestDownloadAptClosureKaliRouting(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux lane")
	}
	old := kaliHomeDownloadFn
	defer func() { kaliHomeDownloadFn = old }()
	called := ""
	kaliHomeDownloadFn = func(pkg, cacheDir string) ([]string, error) {
		called = pkg
		return []string{pkg + "_1_amd64.deb"}, nil
	}
	fetched, err := downloadAptClosure("massdns", t.TempDir())
	if err != nil || called != "massdns" || len(fetched) != 1 {
		t.Fatalf("kali routing: fetched=%v called=%q err=%v", fetched, called, err)
	}
	// Non-Kali package must NOT take the kali route.
	oldClosure, oldDownload := aptDepClosureFn, aptDownloadPkgsFn
	defer func() { aptDepClosureFn, aptDownloadPkgsFn = oldClosure, oldDownload }()
	aptDepClosureFn = func(pkg string) ([]string, error) { return []string{pkg}, nil }
	aptDownloadPkgsFn = func(pkgs []string, cacheDir string) ([]string, error) {
		return []string{pkgs[0] + "_1_amd64.deb"}, nil
	}
	called = ""
	if _, err := downloadAptClosure("nmap", t.TempDir()); err != nil || called != "" {
		t.Fatalf("nmap must use system route: called=%q err=%v", called, err)
	}
	// Opt-out: kali package no longer routes home.
	t.Setenv("SHIKARI_DISABLE_KALI_HOME_APT", "1")
	called = ""
	if _, err := downloadAptClosure("massdns", t.TempDir()); err != nil || called != "" {
		t.Fatalf("opt-out must skip home route: called=%q err=%v", called, err)
	}
}

// Launcher carries prefix interpreter paths that exist.
func TestAptLauncherInterpreterEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell launcher")
	}
	root := t.TempDir()
	bundled := t.TempDir()
	t.Setenv(AptRootEnv, root)
	t.Setenv(BundledDirEnv, bundled)
	for _, d := range []string{
		"usr/bin", "usr/lib/python3/dist-packages",
		"usr/lib/ruby/vendor_ruby", "var/lib/gems/3.2.0",
		"usr/share/perl5",
	} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	entry := &Tool{Name: "commix", Binary: "commix", Method: "apt", Package: "commix"}
	dest, err := writeAptLauncher(entry, "usr/bin/commix")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(dest)
	text := string(data)
	for _, want := range []string{
		`PATH="$ROOT/usr/bin:$ROOT/usr/sbin:$PATH"`,
		`PYTHONPATH="$ROOT/usr/lib/python3/dist-packages"`,
		`RUBYLIB="$ROOT/usr/lib/ruby/vendor_ruby"`,
		`GEM_PATH="$ROOT/var/lib/gems/3.2.0"`,
		`PERL5LIB="$ROOT/usr/share/perl5"`,
		"export PYTHONPATH",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("launcher missing %q:\n%s", want, text)
		}
	}
}

func TestNodeTarballPins(t *testing.T) {
	for _, plat := range []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64", "windows/arm64"} {
		pin, ok := nodeTarballPins[plat]
		if !ok {
			t.Errorf("missing node pin for %s", plat)
			continue
		}
		if len(pin.sha256) != 64 {
			t.Errorf("%s sha256 len %d", plat, len(pin.sha256))
		}
		if !strings.Contains(pin.file, nodeTarballVersion) {
			t.Errorf("%s file %q does not carry pinned version %s", plat, pin.file, nodeTarballVersion)
		}
	}
}

// Fake pinned tarball: ensureBundledNode verifies SHA, extracts,
// and the npm launcher prefers the bundled node.
func TestEnsureBundledNodeFakeTarball(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("tar.gz fixture is the unix asset shape")
	}
	bundled := t.TempDir()
	t.Setenv(BundledDirEnv, bundled)
	pin := nodeTarballPins[runtime.GOOS+"/"+runtime.GOARCH]
	top := strings.TrimSuffix(pin.file, ".tar.gz")
	// Build a minimal node tree tarball.
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	files := map[string]string{
		top + "/bin/node": "#!/bin/sh\necho " + nodeTarballVersion + "\n",
		top + "/lib/node_modules/npm/bin/npm-cli.js": "// fake npm\n",
		top + "/lib/node_modules/npm/package.json":   "{}\n",
	}
	for name, body := range files {
		mode := int64(0o644)
		if strings.HasSuffix(name, "/bin/node") {
			mode = 0o755
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	// Zip-slip entry must be skipped, never written outside.
	if err := tw.WriteHeader(&tar.Header{Name: "../evil", Mode: 0o644, Size: 1}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write([]byte("x"))
	tw.Close()
	gz.Close()
	archive := filepath.Join(t.TempDir(), pin.file)
	if err := os.WriteFile(archive, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	sum, err := sha256File(archive)
	if err != nil {
		t.Fatal(err)
	}
	// Point the pin at the fixture, restore after.
	key := runtime.GOOS + "/" + runtime.GOARCH
	oldPin := nodeTarballPins[key]
	nodeTarballPins[key] = nodeTarballPin{file: pin.file, sha256: sum}
	defer func() { nodeTarballPins[key] = oldPin }()
	oldDL := nodeTarballDownloadFn
	defer func() { nodeTarballDownloadFn = oldDL }()
	nodeTarballDownloadFn = func(ctx context.Context, url, assetName string) (string, error) {
		if !strings.Contains(url, "nodejs.org/dist/"+nodeTarballVersion+"/") {
			return "", fmt.Errorf("unexpected url %s", url)
		}
		// ensureBundledNode removes the temp file; hand it a copy.
		data, err := os.ReadFile(archive)
		if err != nil {
			return "", err
		}
		tmp := filepath.Join(t.TempDir(), assetName)
		return tmp, os.WriteFile(tmp, data, 0o644)
	}
	if err := ensureBundledNode(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !bundledNodeReady() {
		t.Fatal("bundled node not ready after extract")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(bundled), "evil")); err == nil {
		t.Fatal("zip-slip entry escaped the bundled dir")
	}
	// SHA mismatch refuses.
	nodeTarballPins[key] = nodeTarballPin{file: pin.file, sha256: strings.Repeat("0", 64)}
	_ = os.RemoveAll(bundledNodeDir())
	if err := ensureBundledNode(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "does not match the pin") {
		t.Fatalf("sha mismatch err = %v", err)
	}
	// Launcher prefers bundled node, falls back to PATH node.
	nodeTarballPins[key] = nodeTarballPin{file: pin.file, sha256: sum}
	entry := &Tool{Name: "retire", Binary: "retire", Method: "npm", Package: "retire@6.1.3"}
	// npm package.json for bin resolution.
	pkgDir := filepath.Join(bundled, "npm", "node_modules", "retire")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(pkgDir, "package.json"),
		[]byte(`{"bin":{"retire":"lib/cli.js"}}`), 0o644)
	dest, err := writeNpmLauncher(entry)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(dest)
	text := string(data)
	for _, want := range []string{
		`NODE_BIN=node`,
		`if [ -x "$BUNDLED_DIR/` + top + `/bin/node" ]`,
		`exec "$NODE_BIN" "$BUNDLED_DIR/npm/node_modules/retire/lib/cli.js"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("npm launcher missing %q:\n%s", want, text)
		}
	}
}

// ensureNodeNpm: no system node + opt-out = named prerequisite;
// no system node + tarball stub = bundled argv.
func TestEnsureNodeNpmRoutes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PATH fixture is unix-shaped")
	}
	t.Setenv(BundledDirEnv, t.TempDir())
	t.Setenv("PATH", t.TempDir())
	t.Setenv("SHIKARI_DISABLE_NODE_TARBALL", "1")
	if _, _, _, err := ensureNodeNpm(context.Background(), "retire", "retire@6.1.3"); err == nil ||
		!strings.Contains(err.Error(), "BLOCKED (named prerequisite)") {
		t.Fatalf("opt-out err = %v", err)
	}
}
