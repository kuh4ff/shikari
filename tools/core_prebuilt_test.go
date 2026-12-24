package tools

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fix1628: the six core tools must install prebuilt-first with a
// pinned version + SHA-256 per shipped platform, so a fresh user
// without a Go toolchain can install them.
func TestCorePrebuiltPinsComplete(t *testing.T) {
	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	if len(corePrebuiltPins) != 63 {
		t.Fatalf("pinned prebuilt set = %d tools, want 63 distinct (core 6 + 47 generalized + 10 gohost)", len(corePrebuiltPins))
	}
	platforms := []string{"linux/amd64", "linux/arm64", "darwin/arm64", "windows/amd64"}
	for _, name := range CorePrebuiltNames() {
		spec := corePrebuiltFor(name)
		if spec == nil {
			t.Fatalf("%s missing from core prebuilt pins", name)
		}
		entry := cat.Lookup(name)
		if entry == nil {
			t.Fatalf("%s missing from catalog", name)
		}
		if entry.Package == "" {
			t.Errorf("%s: catalog package empty — go fallback source lost", name)
		}
		if spec.Repo == "" || spec.Version == "" || strings.HasPrefix(spec.Version, "v") {
			t.Errorf("%s: bad pin repo/version %q %q", name, spec.Repo, spec.Version)
		}
		for _, plat := range platforms {
			asset, ok := spec.Assets[plat]
			if !ok {
				t.Errorf("%s: no pinned asset for %s", name, plat)
				continue
			}
			if len(asset.SHA256) != 64 {
				t.Errorf("%s %s: sha256 %q is not 64 hex chars", name, plat, asset.SHA256)
			}
			if _, err := hex.DecodeString(asset.SHA256); err != nil {
				t.Errorf("%s %s: sha256 not hex: %v", name, plat, err)
			}
			if !strings.Contains(asset.Name, spec.Version) {
				t.Errorf("%s %s: asset %q does not carry pinned version %s", name, plat, asset.Name, spec.Version)
			}
			parts := strings.Split(plat, "/")
			if !entry.SupportsOS(parts[0], parts[1]) {
				t.Errorf("%s: catalog platforms %v do not include %s but a prebuilt asset is pinned for it", name, entry.Platforms, plat)
			}
		}
	}
}

// fakeCoreZip builds a release-asset zip holding a runnable
// fake binary (shell script) and returns bytes + sha256.
func fakeCoreZip(t *testing.T, binary string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(binary)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("#!/bin/sh\necho \"" + binary + " v9.9.9-test\"\n")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

// stubCorePin replaces subfinder's pin with a test asset served
// by srv, restoring both after the test.
func stubCorePin(t *testing.T, assetName, sha string, handler http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	oldPin := corePrebuiltPins["subfinder"]
	oldBase := corePrebuiltBaseURL
	corePrebuiltPins["subfinder"] = corePrebuiltSpec{
		Repo: "example/subfinder", Version: "9.9.9",
		Assets: map[string]corePrebuiltAsset{
			runtime.GOOS + "/" + runtime.GOARCH: {Name: assetName, SHA256: sha},
		},
	}
	corePrebuiltBaseURL = srv.URL
	t.Cleanup(func() {
		corePrebuiltPins["subfinder"] = oldPin
		corePrebuiltBaseURL = oldBase
	})
}

// coreTempDir is a temp dir on the workspace filesystem: the
// install disk guard needs >=500 MB free and t.TempDir() can
// land on a small tmpfs (/tmp on this VM is 512 MB total).
func coreTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(".", "core-prebuilt-test-*")
	if err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(abs) })
	return abs
}

func coreEntry(t *testing.T) *Tool {
	t.Helper()
	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	e := cat.Lookup("subfinder")
	if e == nil {
		t.Fatal("subfinder not in catalog")
	}
	return e
}

func TestCorePrebuiltInstallNoGo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake binary is a shell script")
	}
	zipBytes, sha := fakeCoreZip(t, "subfinder")
	stubCorePin(t, "subfinder_9.9.9_test.zip", sha, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(zipBytes)
	})
	bundled := coreTempDir(t)
	t.Setenv(BundledDirEnv, bundled)
	// No Go anywhere: empty PATH, fresh HOME (findGo checks
	// ~/workspace/go/bin/go and PATH).
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	res, err := installCoreTool(context.Background(), coreEntry(t))
	if err != nil {
		t.Fatalf("prebuilt install without Go failed: %v", err)
	}
	if res.Method != "prebuilt" || res.Status != "installed" {
		t.Fatalf("result = %+v, want prebuilt/installed", res)
	}
	if !strings.Contains(res.Note, "SHA-256 verified") || !strings.Contains(res.Note, "no Go toolchain needed") {
		t.Errorf("note does not name verification: %q", res.Note)
	}
	if _, err := os.Stat(filepath.Join(bundled, "subfinder")); err != nil {
		t.Errorf("binary not in bundled dir: %v", err)
	}
}

func TestCorePrebuiltChecksumMismatchRefused(t *testing.T) {
	zipBytes, _ := fakeCoreZip(t, "subfinder")
	stubCorePin(t, "subfinder_9.9.9_test.zip", strings.Repeat("0", 64), func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(zipBytes)
	})
	bundled := coreTempDir(t)
	t.Setenv(BundledDirEnv, bundled)
	_, err := installCorePrebuilt(context.Background(), coreEntry(t))
	if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("want SHA-256 mismatch refusal, got %v", err)
	}
	if _, serr := os.Stat(filepath.Join(bundled, "subfinder")); !os.IsNotExist(serr) {
		t.Errorf("binary extracted despite checksum mismatch")
	}
}

func TestCorePrebuiltFailNoGoNamesPrebuiltError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("findGo windows paths may exist on a dev box")
	}
	_, sha := fakeCoreZip(t, "subfinder")
	stubCorePin(t, "subfinder_9.9.9_test.zip", sha, func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	t.Setenv(BundledDirEnv, coreTempDir(t))
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	_, err := installCoreTool(context.Background(), coreEntry(t))
	if err == nil {
		t.Fatal("want error when prebuilt 404s and no Go exists")
	}
	if !strings.Contains(err.Error(), "prebuilt download failed") {
		t.Errorf("error must name the prebuilt failure first: %v", err)
	}
	if strings.Contains(err.Error(), "go toolchain not found (checked") {
		t.Errorf("core tool error regressed to the install-Go dead end: %v", err)
	}
}

func TestCorePrebuiltFailFallsBackOnlyWithGo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake go is a shell script")
	}
	_, sha := fakeCoreZip(t, "subfinder")
	stubCorePin(t, "subfinder_9.9.9_test.zip", sha, func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	bundled := coreTempDir(t)
	t.Setenv(BundledDirEnv, bundled)
	t.Setenv("HOME", t.TempDir())
	// Fake `go` on PATH: `go install <pkg>` drops a runnable
	// binary into $GOBIN, like the real toolchain.
	binDir := t.TempDir()
	fakeGo := "#!/bin/sh\nmkdir -p \"$GOBIN\"\nprintf '#!/bin/sh\\necho subfinder-fake-go\\n' > \"$GOBIN/subfinder\"\nchmod +x \"$GOBIN/subfinder\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "go"), []byte(fakeGo), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+"/usr/bin:/bin")
	res, err := installCoreTool(context.Background(), coreEntry(t))
	if err != nil {
		t.Fatalf("go fallback failed: %v", err)
	}
	if res.Method != "go" || !strings.Contains(res.Note, "go-install fallback") {
		t.Fatalf("result = %+v, want go method with fallback note", res)
	}
}
