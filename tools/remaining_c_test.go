package tools

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestRemainingCProbeTruth(t *testing.T) {
	if got := probeArgsFor("adb", "adb"); len(got) != 1 || got[0][0] != "version" {
		t.Fatalf("adb probe must be `version`, got %v", got)
	}
	if probeArgsFor("ghidra", "analyzeHeadless") != nil {
		t.Fatal("ghidra probe must be nil (BLOCKED, no GUI launch)")
	}
	for _, broken := range []string{
		"error while loading shared libraries: libbase.so.0",
		"importlib.metadata.PackageNotFoundError: No package metadata was found for hashID",
		"exec: java: not found",
	} {
		if !isBrokenProbeOutput(broken) {
			t.Fatalf("broken output not detected: %q", broken)
		}
	}
	if isBrokenProbeOutput("hashID v3.1.4") {
		t.Fatal("real version must not be broken")
	}
	// Zero-byte placeholder is not installed.
	dir := t.TempDir()
	p := filepath.Join(dir, "adb")
	if err := os.WriteFile(p, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if isExecutableBinary(p) {
		t.Fatal("zero-byte binary must not count as executable/installed")
	}
}

func TestRemainingCAptLibSubdirs(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "usr", "lib", "x86_64-linux-gnu", "android")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range existingAptLibDirs(root) {
		if d == "usr/lib/x86_64-linux-gnu/android" {
			found = true
		}
	}
	if !found {
		t.Fatal("multiarch android lib subdir must be on LD_LIBRARY_PATH")
	}
}

func TestRemainingCTakeoverProvision(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"name":"github"}]`))
	}))
	defer srv.Close()
	old := takeoverDataBaseURL
	takeoverDataBaseURL = srv.URL
	defer func() { takeoverDataBaseURL = old }()
	bundled := t.TempDir()
	t.Setenv(BundledDirEnv, bundled)
	if err := provisionTakeoverData(context.Background(), &Tool{Name: "SubOver"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(bundled, "providers.json")); err != nil {
		t.Fatalf("providers.json must land beside binary: %v", err)
	}
	// Empty array refused.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv2.Close()
	takeoverDataBaseURL = srv2.URL
	if err := provisionTakeoverData(context.Background(), &Tool{Name: "SubOver"}); err == nil {
		t.Fatal("empty providers must be refused")
	}
}
