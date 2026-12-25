package tools

// Lane GOHOST13 (25 Dec 2026): per-user Go bootstrap fallback
// for tools that can never be hosted prebuilts (hakip2host /
// getJS no LICENSE, jsluice CGO, govulncheck needs toolchain)
// and any go tool without a pin. Hermetic: no real Go download.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestGoBootstrapPinsComplete(t *testing.T) {
	for _, plat := range []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64", "windows/arm64"} {
		pin, ok := goTarballPins[plat]
		if !ok {
			t.Errorf("no pinned Go tarball for %s", plat)
			continue
		}
		if !strings.HasPrefix(pin.file, goBootstrapVersion+".") {
			t.Errorf("%s file %q does not carry pinned version %s", plat, pin.file, goBootstrapVersion)
		}
		if len(pin.sha256) != 64 {
			t.Errorf("%s sha256 %q is not 64 hex chars", plat, pin.sha256)
		}
		if _, err := hex.DecodeString(pin.sha256); err != nil {
			t.Errorf("%s sha256 not hex: %v", plat, err)
		}
	}
}

// The 4 no-host tools must stay unpinned (hosting them would
// redistribute without a license / half a tool) and stay
// method "go" so the bootstrap route is their install path.
func TestGoBootstrapNoHostToolsUnpinned(t *testing.T) {
	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	// subEX/sigsubs: assets packed (gohost13) but pins held —
	// upstream repos dead (404), hosting decision pending, so
	// bootstrap route must stay their install path too.
	for _, name := range []string{"hakip2host", "getJS", "jsluice", "govulncheck", "subEX", "sigsubs"} {
		if IsPrebuiltTool(name) {
			t.Errorf("%s has a prebuilt pin — no-host verdict broken", name)
		}
		entry := cat.Lookup(name)
		if entry == nil {
			t.Fatalf("%s missing from catalog", name)
		}
		if entry.Method != "go" || entry.Package == "" {
			t.Errorf("%s method/package = %q/%q, want go + package for bootstrap route", name, entry.Method, entry.Package)
		}
	}
}

// noSystemGoEnv hides every system toolchain findGo knows:
// empty HOME (no ~/workspace/go), empty PATH, empty bundled dir.
func noSystemGoEnv(t *testing.T) string {
	t.Helper()
	bundled := t.TempDir()
	t.Setenv(BundledDirEnv, bundled)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("PATH", t.TempDir())
	t.Setenv("SHIKARI_GO_BOOTSTRAP", "")
	t.Setenv("SHIKARI_DISABLE_GO_BOOTSTRAP", "")
	SetGoBootstrapConsent(false)
	t.Cleanup(func() { SetGoBootstrapConsent(false) })
	if _, err := findGo(); err == nil {
		t.Skip("system Go still resolvable in this env")
	}
	return bundled
}

func TestGoBootstrapUnaskedNeverDownloads(t *testing.T) {
	noSystemGoEnv(t)
	called := false
	old := goTarballDownloadFn
	goTarballDownloadFn = func(ctx context.Context, url, assetName string) (string, error) {
		called = true
		return "", nil
	}
	t.Cleanup(func() { goTarballDownloadFn = old })

	_, _, _, err := ensureGo(context.Background(), "hakip2host")
	if err == nil {
		t.Fatal("ensureGo without consent must refuse, not download")
	}
	if called {
		t.Fatal("bootstrap downloaded without consent")
	}
	for _, want := range []string{"--yes", "SHIKARI_GO_BOOTSTRAP=1", "no sudo", goBootstrapVersion} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("unasked error missing %q: %v", want, err)
		}
	}
}

func TestGoBootstrapDisabledNamed(t *testing.T) {
	noSystemGoEnv(t)
	t.Setenv("SHIKARI_DISABLE_GO_BOOTSTRAP", "1")
	SetGoBootstrapConsent(true) // disable must win over consent
	if goBootstrapState() != "disabled" {
		t.Fatalf("state = %q, want disabled", goBootstrapState())
	}
	_, _, _, err := ensureGo(context.Background(), "govulncheck")
	if err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("disabled ensureGo err = %v", err)
	}
}

// fakeGoTarball builds a go/bin/go script tarball and returns
// its path + sha256.
func fakeGoTarball(t *testing.T) (string, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	script := "#!/bin/sh\necho \"go version " + goBootstrapVersion + " linux/amd64\"\n"
	for _, e := range []struct {
		name string
		mode int64
		body string
	}{
		{"go/bin/go", 0o755, script},
		{"go/VERSION", 0o644, goBootstrapVersion + "\n"},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Mode: e.mode, Size: int64(len(e.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "fake-go.tar.gz")
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return p, hex.EncodeToString(sum[:])
}

// allowSmallTmpfs drops the 1 GiB free-space floor for the
// extract tests (CI/VM /tmp can be a 512 MB tmpfs; the fake
// tarball is bytes, the production floor is untouched).
func allowSmallTmpfs(t *testing.T) {
	t.Helper()
	old := goBootstrapMinFreeBytes
	goBootstrapMinFreeBytes = 0
	t.Cleanup(func() { goBootstrapMinFreeBytes = old })
}

func TestGoBootstrapConsentedExtractsPinned(t *testing.T) {
	allowSmallTmpfs(t)
	if runtime.GOOS == "windows" {
		t.Skip("fake go script is unix")
	}
	bundled := noSystemGoEnv(t)
	tarball, sum := fakeGoTarball(t)

	plat := runtime.GOOS + "/" + runtime.GOARCH
	oldPin := goTarballPins[plat]
	goTarballPins[plat] = goTarballPin{file: goBootstrapVersion + ".fake.tar.gz", sha256: sum, sizeMB: 1}
	t.Cleanup(func() { goTarballPins[plat] = oldPin })
	old := goTarballDownloadFn
	goTarballDownloadFn = func(ctx context.Context, url, assetName string) (string, error) {
		if !strings.HasPrefix(url, "https://go.dev/dl/") {
			t.Errorf("bootstrap URL = %q, want official go.dev", url)
		}
		// ensureBundledGo removes the download; hand it a copy.
		data, err := os.ReadFile(tarball)
		if err != nil {
			return "", err
		}
		cp := filepath.Join(bundled, "dl.tar.gz")
		return cp, os.WriteFile(cp, data, 0o644)
	}
	t.Cleanup(func() { goTarballDownloadFn = old })

	SetGoBootstrapConsent(true)
	bin, bootstrapped, note, err := ensureGo(context.Background(), "getJS")
	if err != nil {
		t.Fatal(err)
	}
	if !bootstrapped || bin != bundledGoBin() {
		t.Fatalf("bin/bootstrapped = %q/%v, want %q/true", bin, bootstrapped, bundledGoBin())
	}
	if !strings.Contains(note, "no sudo") {
		t.Errorf("note = %q, want no-sudo route named", note)
	}
	// Second call reuses the extracted toolchain (findGo path),
	// still flagged bootstrapped for GOTOOLCHAIN=local.
	bin2, bootstrapped2, _, err := ensureGo(context.Background(), "getJS")
	if err != nil || bin2 != bin || !bootstrapped2 {
		t.Fatalf("reuse = %q/%v/%v", bin2, bootstrapped2, err)
	}
}

func TestGoBootstrapShaMismatchRefuses(t *testing.T) {
	allowSmallTmpfs(t)
	if runtime.GOOS == "windows" {
		t.Skip("fake go script is unix")
	}
	bundled := noSystemGoEnv(t)
	tarball, _ := fakeGoTarball(t)
	plat := runtime.GOOS + "/" + runtime.GOARCH
	oldPin := goTarballPins[plat]
	goTarballPins[plat] = goTarballPin{file: goBootstrapVersion + ".fake.tar.gz", sha256: strings.Repeat("0", 64), sizeMB: 1}
	t.Cleanup(func() { goTarballPins[plat] = oldPin })
	old := goTarballDownloadFn
	goTarballDownloadFn = func(ctx context.Context, url, assetName string) (string, error) {
		data, err := os.ReadFile(tarball)
		if err != nil {
			return "", err
		}
		cp := filepath.Join(bundled, "dl.tar.gz")
		return cp, os.WriteFile(cp, data, 0o644)
	}
	t.Cleanup(func() { goTarballDownloadFn = old })

	SetGoBootstrapConsent(true)
	_, _, _, err := ensureGo(context.Background(), "jsluice")
	if err == nil || !strings.Contains(err.Error(), "does not match the pin") {
		t.Fatalf("sha mismatch err = %v", err)
	}
	if _, serr := os.Stat(bundledGoDir()); !os.IsNotExist(serr) {
		t.Fatalf("mismatched tarball was extracted to %s", bundledGoDir())
	}
}
