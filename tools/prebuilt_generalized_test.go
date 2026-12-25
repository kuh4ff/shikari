package tools

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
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

// Generalized prebuilt pins (24 Dec 2026): 47 more go-method
// tools pinned linux/amd64 on top of the core six, plus 10
// gohost pins (25 Dec 2026) = 63, gohost13 +7 = 70 distinct.
// Every pin must resolve to a catalog go entry (the go fallback
// source), carry an exact-tag download URL and a 64-hex SHA-256.
func TestPrebuiltPinsGeneralizedComplete(t *testing.T) {
	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	if len(corePrebuiltPins) != 70 {
		t.Fatalf("pinned prebuilt set = %d tools, want 70 distinct (core 6 + 47 + 17 gohost)", len(corePrebuiltPins))
	}
	if got := len(PrebuiltNames()); got != 70 {
		t.Fatalf("PrebuiltNames = %d, want 70", got)
	}
	core := map[string]bool{}
	for _, n := range CorePrebuiltNames() {
		core[n] = true
	}
	// Gohost pins (25 Dec 2026): SHIKARI-hosted on
	// kuh4ff/shikari-tools tools-v1, multi-platform by design
	// (page-fetch linux only). Distinct from the 47 upstream
	// linux/amd64-only generalized pins.
	gohost := map[string]int{
		"cdnstrip": 4, "gf": 4, "hakrevdns": 4, "jsubfinder": 4,
		"kxss": 4, "page-fetch": 2, "secretz": 4, "sourcemapper": 4,
		"github-subdomains": 4, "gitlab-subdomains": 4,
		// gohost13 (25 Dec 2026): 4 permissive + 3 GPL
		// source-offer, 4 platforms each.
		"SubOver": 4, "s3enum": 4, "shortscan": 4, "sdlookup": 4,
		"gotator": 4, "hakrawler": 4, "subzy": 4,
	}
	nonCore, gohostSeen := 0, 0
	for _, name := range PrebuiltNames() {
		spec := corePrebuiltFor(name)
		entry := cat.Lookup(name)
		if entry == nil {
			t.Fatalf("%s pinned but missing from catalog", name)
		}
		if entry.Method != "go" || entry.Package == "" {
			t.Errorf("%s: catalog method/package = %q/%q, want go + package (fallback source)", name, entry.Method, entry.Package)
		}
		if spec.Repo == "" || spec.Version == "" || strings.HasPrefix(spec.Version, "v") {
			t.Errorf("%s: bad pin repo/version %q %q", name, spec.Repo, spec.Version)
		}
		asset, ok := spec.Assets["linux/amd64"]
		if !ok {
			t.Errorf("%s: no linux/amd64 pinned asset", name)
			continue
		}
		if len(asset.SHA256) != 64 {
			t.Errorf("%s: sha256 %q is not 64 hex chars", name, asset.SHA256)
		}
		if _, err := hex.DecodeString(asset.SHA256); err != nil {
			t.Errorf("%s: sha256 not hex: %v", name, err)
		}
		wantURL := "https://github.com/" + spec.Repo + "/releases/download/" + spec.tag() + "/" + asset.Name
		if got := spec.downloadURL(asset); got != wantURL {
			t.Errorf("%s: downloadURL = %q, want exact-tag %q", name, got, wantURL)
		}
		if wantAssets, isGohost := gohost[name]; isGohost {
			gohostSeen++
			if spec.Repo != "kuh4ff/shikari-tools" || spec.Tag != "tools-v1" {
				t.Errorf("%s: gohost pin repo/tag = %q/%q, want kuh4ff/shikari-tools tools-v1", name, spec.Repo, spec.Tag)
			}
			if len(spec.Assets) != wantAssets {
				t.Errorf("%s: gohost pin has %d platform assets, want %d", name, len(spec.Assets), wantAssets)
			}
			for plat, a := range spec.Assets {
				if len(a.SHA256) != 64 {
					t.Errorf("%s %s: sha256 %q is not 64 hex chars", name, plat, a.SHA256)
				}
			}
		} else if !core[name] {
			nonCore++
			if len(spec.Assets) != 1 {
				t.Errorf("%s: generalized pin has %d platform assets, want linux/amd64 only", name, len(spec.Assets))
			}
		}
	}
	if nonCore != 47 {
		t.Fatalf("generalized (non-core, non-gohost) pins = %d distinct, want 47", nonCore)
	}
	if gohostSeen != 17 {
		t.Fatalf("gohost pins = %d distinct, want 17", gohostSeen)
	}
}

// Exact-tag pins: upstream tags that are not "v"+version must
// survive verbatim into the download URL.
func TestPrebuiltExactTags(t *testing.T) {
	for name, wantTag := range map[string]string{
		"gowitness": "3.2.2",
		"airixss":   "att",
		"jsleak":    "jsleak_v2.2",
		"dalfox":    "v3.3.0",
		"bxss":      "v0.0.3",
		"wafme0w":   "v3.1.0",
	} {
		spec := corePrebuiltFor(name)
		if spec == nil {
			t.Fatalf("%s not pinned", name)
		}
		if spec.tag() != wantTag {
			t.Errorf("%s tag = %q, want exact %q", name, spec.tag(), wantTag)
		}
		asset := spec.Assets["linux/amd64"]
		if !strings.Contains(spec.downloadURL(asset), "/releases/download/"+wantTag+"/") {
			t.Errorf("%s URL %q does not carry exact tag %q", name, spec.downloadURL(asset), wantTag)
		}
	}
	// wafme0w: catalog source Lu1sDV/wafme0w was renamed upstream
	// to Lu1sDV/wafmeow; the pin must use the effective repo.
	if spec := corePrebuiltFor("wafme0w"); spec.Repo != "Lu1sDV/wafmeow" {
		t.Errorf("wafme0w repo = %q, want renamed Lu1sDV/wafmeow", spec.Repo)
	}
}

// stubPin replaces one tool's pin with a test asset served by a
// local server, restoring both after the test.
func stubPin(t *testing.T, name string, spec corePrebuiltSpec, handler http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	oldPin, hadPin := corePrebuiltPins[name]
	oldBase := corePrebuiltBaseURL
	corePrebuiltPins[name] = spec
	corePrebuiltBaseURL = srv.URL
	t.Cleanup(func() {
		if hadPin {
			corePrebuiltPins[name] = oldPin
		} else {
			delete(corePrebuiltPins, name)
		}
		corePrebuiltBaseURL = oldBase
	})
}

func catalogEntry(t *testing.T, name string) *Tool {
	t.Helper()
	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	e := cat.Lookup(name)
	if e == nil {
		t.Fatalf("%s not in catalog", name)
	}
	return e
}

// A generalized (non-core) pinned tool installs prebuilt with no
// Go toolchain anywhere.
func TestPrebuiltGeneralizedInstallNoGo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake binary is a shell script")
	}
	zipBytes, sha := fakeCoreZip(t, "amass")
	stubPin(t, "amass", corePrebuiltSpec{
		Repo: "example/amass", Version: "9.9.9",
		Assets: map[string]corePrebuiltAsset{
			runtime.GOOS + "/" + runtime.GOARCH: {Name: "amass_linux_amd64.zip", SHA256: sha},
		},
	}, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(zipBytes)
	})
	bundled := coreTempDir(t)
	t.Setenv(BundledDirEnv, bundled)
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	res, err := installPrebuiltTool(context.Background(), catalogEntry(t, "amass"))
	if err != nil {
		t.Fatalf("generalized prebuilt install without Go failed: %v", err)
	}
	if res.Method != "prebuilt" || res.Status != "installed" {
		t.Fatalf("result = %+v, want prebuilt/installed", res)
	}
	if _, err := os.Stat(filepath.Join(bundled, "amass")); err != nil {
		t.Errorf("binary not in bundled dir: %v", err)
	}
}

// ArchiveBinary: the binary inside the archive (wafmeow) differs
// from the catalog binary (wafme0w); it must land under the
// catalog name.
func TestPrebuiltArchiveBinaryRename(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake binary is a shell script")
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte("#!/bin/sh\necho wafmeow-test\n")
	if err := tw.WriteHeader(&tar.Header{Name: "wafmeow", Mode: 0o755, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	sha := hex.EncodeToString(sum[:])
	stubPin(t, "wafme0w", corePrebuiltSpec{
		Repo: "example/wafmeow", Version: "9.9.9", ArchiveBinary: "wafmeow",
		Assets: map[string]corePrebuiltAsset{
			runtime.GOOS + "/" + runtime.GOARCH: {Name: "wafmeow_v9.9.9_linux_amd64.tar.gz", SHA256: sha},
		},
	}, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(buf.Bytes())
	})
	bundled := coreTempDir(t)
	t.Setenv(BundledDirEnv, bundled)
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	res, err := installPrebuiltTool(context.Background(), catalogEntry(t, "wafme0w"))
	if err != nil {
		t.Fatalf("archive-binary rename install failed: %v", err)
	}
	if filepath.Base(res.Path) != "wafme0w" {
		t.Errorf("installed path = %q, want catalog binary name wafme0w", res.Path)
	}
	if _, err := os.Stat(filepath.Join(bundled, "wafme0w")); err != nil {
		t.Errorf("wafme0w not in bundled dir: %v", err)
	}
}

// No pinned asset for this platform: without Go the error names
// the pinned platforms honestly; with Go the fallback installs.
func TestPrebuiltNoAssetForPlatformFallbackOnlyWithGo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake go is a shell script")
	}
	_, sha := fakeCoreZip(t, "amass")
	otherPlat := "darwin/arm64"
	if runtime.GOOS+"/"+runtime.GOARCH == otherPlat {
		otherPlat = "linux/amd64"
	}
	stubPin(t, "amass", corePrebuiltSpec{
		Repo: "example/amass", Version: "9.9.9",
		Assets: map[string]corePrebuiltAsset{
			otherPlat: {Name: "amass_other.zip", SHA256: sha},
		},
	}, func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	bundled := coreTempDir(t)
	t.Setenv(BundledDirEnv, bundled)
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	_, err := installPrebuiltTool(context.Background(), catalogEntry(t, "amass"))
	if err == nil {
		t.Fatal("want error: no pinned asset for this platform and no Go")
	}
	if !strings.Contains(err.Error(), "no pinned prebuilt asset for "+runtime.GOOS+"/"+runtime.GOARCH+" (pinned: "+otherPlat+")") {
		t.Errorf("error must name pinned platforms honestly: %v", err)
	}
	if !strings.Contains(err.Error(), "no Go toolchain present") {
		t.Errorf("error must name the unavailable go fallback: %v", err)
	}

	// Same pin, fake Go present: fallback installs.
	binDir := t.TempDir()
	fakeGo := "#!/bin/sh\nmkdir -p \"$GOBIN\"\nprintf '#!/bin/sh\\necho amass-fake-go\\n' > \"$GOBIN/amass\"\nchmod +x \"$GOBIN/amass\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "go"), []byte(fakeGo), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+"/usr/bin:/bin")
	res, err := installPrebuiltTool(context.Background(), catalogEntry(t, "amass"))
	if err != nil {
		t.Fatalf("go fallback failed: %v", err)
	}
	if res.Method != "go" || !strings.Contains(res.Note, "go-install fallback") {
		t.Fatalf("result = %+v, want go method with fallback note", res)
	}
}
