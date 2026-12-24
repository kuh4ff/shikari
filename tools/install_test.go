package tools

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCheckFreeBytesThreshold(t *testing.T) {
	if err := checkFreeBytes(MinFreeBytes - 1); err == nil {
		t.Fatal("want error below 500 MB")
	} else if !strings.Contains(err.Error(), "MB free") {
		t.Fatalf("want error to name the free-space number, got %v", err)
	}
	if err := checkFreeBytes(MinFreeBytes); err != nil {
		t.Fatalf("want exactly 500 MB to pass, got %v", err)
	}
}

func TestCheckDisk(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(BundledDirEnv, dir)
	free, err := CheckDisk()
	// The test tmpfs may hold less than 500 MB: CheckDisk must
	// then refuse AND report the free-space number. Either way
	// the reported free bytes must match the filesystem.
	actual, derr := diskFreeBytes(dir)
	if derr != nil {
		t.Fatal(derr)
	}
	if free != actual {
		t.Fatalf("want CheckDisk to report %d free bytes, got %d", actual, free)
	}
	if actual >= MinFreeBytes && err != nil {
		t.Fatalf("want CheckDisk to pass with %d free, got %v", actual, err)
	}
	if actual < MinFreeBytes {
		if err == nil || !strings.Contains(err.Error(), "MB free") {
			t.Fatalf("want refusal naming the free-space number, got %v", err)
		}
	}
}

func TestBuildGoInstall(t *testing.T) {
	ctx := context.Background()
	cmd := buildGoInstall(ctx, "/usr/local/go/bin/go", "github.com/example/tool/cmd/tool@latest", "/tmp/bundled", "tool")
	if len(cmd.Args) != 3 || cmd.Args[1] != "install" || cmd.Args[2] != "github.com/example/tool/cmd/tool@latest" {
		t.Fatalf("want [go install <package>], got %v", cmd.Args)
	}
	found := false
	for _, e := range cmd.Env {
		if e == "GOBIN=/tmp/bundled" {
			found = true
		}
	}
	if !found {
		t.Fatalf("want GOBIN=/tmp/bundled in env, got %v", cmd.Env)
	}
}

func TestMatchAssetPattern(t *testing.T) {
	pattern := "subfinder_{version}_{os}_{arch}.zip"
	good := []string{
		fmt.Sprintf("subfinder_v2.1.0_%s_%s.zip", runtime.GOOS, runtime.GOARCH),
		fmt.Sprintf("subfinder_2.1.0_%s_%s.zip", runtime.GOOS, runtime.GOARCH),
		fmt.Sprintf("SUBFINDER_V2.1.0_%s_%s.ZIP", runtime.GOOS, runtime.GOARCH),
	}
	for _, name := range good {
		if !MatchAssetPattern(pattern, name) {
			t.Errorf("want %q to match %q", name, pattern)
		}
	}
	bad := []string{
		fmt.Sprintf("subfinder_v2.1.0_%s_arm64.zip", runtime.GOOS),
		fmt.Sprintf("subfinder_v2.1.0_windows_%s.zip", runtime.GOARCH),
		"subfinder_v2.1.0_linux_amd64.tar.gz",
		"subfinder_checksums.txt",
	}
	// The arm64/windows cases only apply when they differ from the runtime values.
	for _, name := range bad {
		if runtime.GOARCH == "arm64" && strings.Contains(name, "arm64") {
			continue
		}
		if runtime.GOOS == "windows" && strings.Contains(name, "windows") {
			continue
		}
		if MatchAssetPattern(pattern, name) {
			t.Errorf("want %q NOT to match %q", name, pattern)
		}
	}
	if MatchAssetPattern("tool_{bogus}.zip", "tool_x.zip") {
		t.Error("want unknown placeholder to fail matching")
	}
}

func TestPickReleaseAsset(t *testing.T) {
	assets := []githubAsset{
		{Name: "tool_checksums.txt", BrowserDownloadURL: "https://example.invalid/sums"},
		{Name: fmt.Sprintf("tool_v1.0.0_%s_%s.tar.gz", runtime.GOOS, runtime.GOARCH), BrowserDownloadURL: "https://example.invalid/tool"},
	}
	got := PickReleaseAsset("tool_{version}_{os}_{arch}.tar.gz", assets)
	if got == nil || !strings.Contains(got.Name, "tar.gz") {
		t.Fatalf("want the tar.gz asset, got %+v", got)
	}
	if PickReleaseAsset("tool_{version}_{os}_{arch}.rpm", assets) != nil {
		t.Fatal("want no match for an .rpm pattern")
	}
}

func TestParseChecksums(t *testing.T) {
	data := []byte("abc123" + strings.Repeat("0", 58) + "  tool_v1.0.0_linux_amd64.tar.gz\n" +
		"deadbeef" + strings.Repeat("0", 56) + " *tool_v1.0.0_windows_amd64.zip\n" +
		"not-a-checksum line\n")
	sums := parseChecksums(data)
	if len(sums) != 2 {
		t.Fatalf("want 2 entries, got %v", sums)
	}
	if sums["tool_v1.0.0_linux_amd64.tar.gz"] != "abc123"+strings.Repeat("0", 58) {
		t.Fatalf("bad linux entry: %v", sums)
	}
}

func TestPipModuleName(t *testing.T) {
	e := &Tool{Name: "x", Package: "my-tool"}
	m, err := pipModuleName(e)
	if err != nil || m != "my_tool" {
		t.Fatalf("want my_tool, got %q, %v", m, err)
	}
	mod := "custom.mod"
	e2 := &Tool{Name: "y", Package: "y", Module: &mod}
	m, err = pipModuleName(e2)
	if err != nil || m != "custom.mod" {
		t.Fatalf("want custom.mod, got %q, %v", m, err)
	}
	empty := ""
	e3 := &Tool{Name: "z", Package: "z", Module: &empty}
	if _, err := pipModuleName(e3); err == nil || !strings.Contains(err.Error(), `"z"`) {
		t.Fatalf("want error naming tool z for an empty module, got %v", err)
	}
}

func TestExtractZip(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "tool.zip")
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("nested/tool")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("#!/bin/sh\necho hi\n")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archive, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	dest, err := extractBinary(archive, "tool", dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	// Unix exec bits do not exist on Windows (files report 0666);
	// the executable-bit assertion is Unix-only. (plan/81)
	if runtime.GOOS != "windows" && st.Mode()&0o111 == 0 {
		t.Fatal("want extracted binary executable")
	}
}

func TestExtractTarGz(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "tool.tar.gz")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	data := []byte("#!/bin/sh\necho hi\n")
	if err := tw.WriteHeader(&tar.Header{Name: "tool-1.0/tool", Mode: 0o755, Size: int64(len(data))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	dest, err := extractBinary(archive, "tool", dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dest); err != nil {
		t.Fatal(err)
	}
}

func TestExtractZipMissingBinary(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "tool.zip")
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("other")
	w.Write([]byte("x"))
	zw.Close()
	os.WriteFile(archive, buf.Bytes(), 0o644)
	if _, err := extractBinary(archive, "tool", dir); err == nil {
		t.Fatal("want error when the archive has no such binary")
	}
}

func TestWritePipLauncher(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(BundledDirEnv, dir)
	e := &Tool{Name: "mytool", Binary: "mytool", Package: "my-tool"}
	dest, err := writePipLauncher(e, "my_tool")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	// The launcher runs `python -m <module>` on Windows (the
	// interpreter is python.exe there) and `python3 -m` on Unix.
	// Accept either spelling. (plan/81)
	if (!strings.Contains(string(data), "python3 -m my_tool") && !strings.Contains(string(data), "python -m my_tool")) || !strings.Contains(string(data), "pylibs") {
		t.Fatalf("launcher missing module/pylibs: %s", data)
	}
	// A package whose entry is a same-named file inside the
	// package (sqlmap 1.10.11: pylibs/sqlmap/sqlmap.py, no
	// __main__.py) must be launched by that file, not `python -m`.
	sqlmapDir := filepath.Join(dir, "pylibs", "sqlmap")
	if err := os.MkdirAll(sqlmapDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sqlmapDir, "sqlmap.py"), []byte("print('sqlmap')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e2 := &Tool{Name: "sqlmap", Binary: "sqlmap", Package: "sqlmap"}
	dest2, err := writePipLauncher(e2, "sqlmap")
	if err != nil {
		t.Fatal(err)
	}
	data2, err := os.ReadFile(dest2)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data2), "sqlmap.py") || strings.Contains(string(data2), "python -m sqlmap") {
		t.Fatalf("launcher must invoke the entry file, not python -m: %s", data2)
	}

	st, _ := os.Stat(dest)
	// Unix exec bits do not exist on Windows. (plan/81)
	if runtime.GOOS != "windows" && st.Mode()&0o111 == 0 {
		t.Fatal("want launcher executable")
	}
}

func TestInstallUnknownTool(t *testing.T) {
	t.Setenv(BundledDirEnv, t.TempDir())
	if _, err := Install("definitely-not-a-tool"); err == nil || !strings.Contains(err.Error(), "no such tool") {
		t.Fatalf("want unknown-tool error, got %v", err)
	}
}
