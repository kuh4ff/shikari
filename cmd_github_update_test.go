package main

// GitHub update (0.162.10): local release server only, no real
// network. Covers semver, --check notice/exit signal, consent
// gate, checksum refusal, full apply (archive -> verify ->
// staged version proof -> atomic replace + rollback), cache
// notice freshness, doctor offline naming, Windows rename path.

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func fakeBinaryScript(ver string) []byte {
	return []byte("#!/bin/sh\necho \"shikari " + ver + "\"\n")
}

func makeTarGz(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "./" + name, Mode: 0o755, Size: int64(len(data))}); err != nil {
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
	return buf.Bytes()
}

func makeZip(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// releaseServer serves a fake GitHub latest-release API plus the
// archive and checksums.txt for the current platform.
func releaseServer(t *testing.T, latest string, archive []byte, corruptChecksum bool) *httptest.Server {
	t.Helper()
	assetName := ghAssetName(latest, runtime.GOOS, runtime.GOARCH)
	sum := sha256.Sum256(archive)
	sha := hex.EncodeToString(sum[:])
	if corruptChecksum {
		sha = strings.Repeat("0", 64)
	}
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		rel := ghRelease{
			TagName: "v" + latest,
			HTMLURL: srv.URL + "/releases/v" + latest,
			Assets: []ghAsset{
				{Name: assetName, BrowserDownloadURL: srv.URL + "/dl/" + assetName},
				{Name: "checksums.txt", BrowserDownloadURL: srv.URL + "/dl/checksums.txt"},
			},
		}
		_ = json.NewEncoder(w).Encode(rel)
	})
	mux.HandleFunc("/dl/"+assetName, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(archive)
	})
	mux.HandleFunc("/dl/checksums.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s  %s\n", sha, assetName)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	t.Setenv("SHIKARI_UPDATE_API_URL", srv.URL+"/releases/latest")
	t.Setenv("SHIKARI_UPDATE_CACHE_FILE", filepath.Join(t.TempDir(), "cache.json"))
	return srv
}

func withVersion(t *testing.T, v string) {
	t.Helper()
	old := version
	version = v
	t.Cleanup(func() { version = old })
}

func TestCompareSemverUpdate(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.162.9", "0.162.10", -1},
		{"0.162.10", "0.162.9", 1},
		{"0.162.10", "v0.162.10", 0},
		{"0.1.0-phase0", "0.162.10", -1},
		{"0.162.10-rc1", "0.162.10", -1},
		{"1.0.0", "0.999.999", 1},
		{"dev", "0.162.10", -1},
	}
	for _, c := range cases {
		if got := compareSemver(c.a, c.b); got != c.want {
			t.Errorf("compareSemver(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestGitHubUpdateCheckNoticeAndExitSignal(t *testing.T) {
	withVersion(t, "0.162.9")
	releaseServer(t, "0.162.10", []byte("unused"), false)
	var out bytes.Buffer
	err := cmdGitHubUpdate([]string{"--check"}, strings.NewReader(""), &out, false)
	if err != errUpdateAvailable {
		t.Fatalf("--check err=%v want errUpdateAvailable (exit 2)", err)
	}
	if !strings.Contains(out.String(), "0.162.9 -> 0.162.10") {
		t.Fatalf("notice missing: %s", out.String())
	}
	// Cache was written for bare/doctor.
	notice, stale := cachedUpdateNotice()
	if stale || !strings.Contains(notice, "0.162.10") {
		t.Fatalf("cached notice=%q stale=%v", notice, stale)
	}
}

func TestGitHubUpdateUpToDate(t *testing.T) {
	withVersion(t, "0.162.10")
	releaseServer(t, "0.162.10", []byte("unused"), false)
	var out bytes.Buffer
	if err := cmdGitHubUpdate([]string{"--check"}, strings.NewReader(""), &out, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "up to date") {
		t.Fatalf("out=%s", out.String())
	}
}

func TestGitHubUpdateConsentGate(t *testing.T) {
	withVersion(t, "0.162.9")
	releaseServer(t, "0.162.10", []byte("unused"), false)
	var out bytes.Buffer
	// Non-interactive without --yes: refuse, download nothing.
	err := cmdGitHubUpdate(nil, strings.NewReader(""), &out, false)
	if err == nil || !strings.Contains(err.Error(), "without consent") {
		t.Fatalf("err=%v want consent refusal", err)
	}
	// Interactive "n": cancelled, no error.
	out.Reset()
	if err := cmdGitHubUpdate(nil, strings.NewReader("n\n"), &out, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "cancelled") {
		t.Fatalf("out=%s", out.String())
	}
}

func TestGitHubUpdateApplyReplacesAndKeepsRollback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake binary is a shell script")
	}
	withVersion(t, "0.162.9")
	archive := makeTarGz(t, "shikari", fakeBinaryScript("0.162.10"))
	releaseServer(t, "0.162.10", archive, false)

	dir := t.TempDir()
	exe := filepath.Join(dir, "shikari")
	if err := os.WriteFile(exe, fakeBinaryScript("0.162.9"), 0o755); err != nil {
		t.Fatal(err)
	}
	rel, err := fetchLatestRelease(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := applyReleaseUpdate(context.Background(), rel, exe, &out); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(exe)
	if !strings.Contains(string(got), "0.162.10") {
		t.Fatalf("exe not replaced: %s", got)
	}
	backup, err := os.ReadFile(exe + ".bak-prev")
	if err != nil || !strings.Contains(string(backup), "0.162.9") {
		t.Fatalf("rollback copy wrong: %v %s", err, backup)
	}
	if !strings.Contains(out.String(), "checksum verified") ||
		!strings.Contains(out.String(), "0.162.10 installed") {
		t.Fatalf("out=%s", out.String())
	}
}

func TestGitHubUpdateChecksumMismatchRefuses(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake binary is a shell script")
	}
	withVersion(t, "0.162.9")
	archive := makeTarGz(t, "shikari", fakeBinaryScript("0.162.10"))
	releaseServer(t, "0.162.10", archive, true)

	dir := t.TempDir()
	exe := filepath.Join(dir, "shikari")
	if err := os.WriteFile(exe, fakeBinaryScript("0.162.9"), 0o755); err != nil {
		t.Fatal(err)
	}
	rel, err := fetchLatestRelease(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	err = applyReleaseUpdate(context.Background(), rel, exe, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "CHECKSUM MISMATCH") {
		t.Fatalf("err=%v want checksum refusal", err)
	}
	got, _ := os.ReadFile(exe)
	if !strings.Contains(string(got), "0.162.9") {
		t.Fatalf("exe touched on mismatch: %s", got)
	}
}

func TestGitHubUpdateStagedWrongVersionRefuses(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake binary is a shell script")
	}
	withVersion(t, "0.162.9")
	// Archive checksum is valid but the binary inside reports a
	// different version: must refuse before replacing.
	archive := makeTarGz(t, "shikari", fakeBinaryScript("9.9.9"))
	releaseServer(t, "0.162.10", archive, false)
	dir := t.TempDir()
	exe := filepath.Join(dir, "shikari")
	if err := os.WriteFile(exe, fakeBinaryScript("0.162.9"), 0o755); err != nil {
		t.Fatal(err)
	}
	rel, err := fetchLatestRelease(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	err = applyReleaseUpdate(context.Background(), rel, exe, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "expected version 0.162.10") {
		t.Fatalf("err=%v want staged-version refusal", err)
	}
	got, _ := os.ReadFile(exe)
	if !strings.Contains(string(got), "0.162.9") {
		t.Fatalf("exe touched: %s", got)
	}
}

func TestAtomicReplaceWindowsRenamePath(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "shikari.exe")
	staged := filepath.Join(dir, ".shikari-update-staged.exe")
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	backup, err := atomicReplace(exe, staged, "windows")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "new" {
		t.Fatalf("exe=%s want new", got)
	}
	bak, _ := os.ReadFile(backup)
	if string(bak) != "old" {
		t.Fatalf("backup=%s want old", bak)
	}
}

func TestExtractZipBinary(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "a.zip")
	if err := os.WriteFile(archive, makeZip(t, "shikari.exe", []byte("MZfake")), 0o644); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "staged.exe")
	if err := extractStagedBinary(archive, "shikari_0.162.10_windows_amd64.zip", dest); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dest)
	if string(got) != "MZfake" {
		t.Fatalf("dest=%s", got)
	}
}

func TestCachedNoticeStaleAndOptOut(t *testing.T) {
	withVersion(t, "0.162.9")
	cache := filepath.Join(t.TempDir(), "cache.json")
	t.Setenv("SHIKARI_UPDATE_CACHE_FILE", cache)
	write := func(at time.Time) {
		data, _ := json.Marshal(ghUpdateCache{CheckedAt: at, Latest: "0.162.10"})
		if err := os.WriteFile(cache, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(time.Now())
	notice, stale := cachedUpdateNotice()
	if stale || !strings.Contains(notice, "0.162.10") {
		t.Fatalf("fresh cache notice=%q stale=%v", notice, stale)
	}
	write(time.Now().Add(-25 * time.Hour))
	if _, stale := cachedUpdateNotice(); !stale {
		t.Fatal("25h cache must be stale")
	}
	t.Setenv("SHIKARI_NO_UPDATE_CHECK", "1")
	if notice, stale := cachedUpdateNotice(); notice != "" || stale {
		t.Fatalf("opt-out notice=%q stale=%v", notice, stale)
	}
	if c := doctorUpdateCheck(); c.Status != "PASS" || !strings.Contains(c.Detail, "disabled") {
		t.Fatalf("doctor opt-out=%+v", c)
	}
}

func TestDoctorUpdateOfflineNamedNotFail(t *testing.T) {
	withVersion(t, "0.162.9")
	cache := filepath.Join(t.TempDir(), "cache.json")
	t.Setenv("SHIKARI_UPDATE_CACHE_FILE", cache)
	// Stale cache + unreachable API (loopback port 1): doctor
	// names offline, shows stale result, WARN not FAIL.
	data, _ := json.Marshal(ghUpdateCache{
		CheckedAt: time.Now().Add(-48 * time.Hour), Latest: "0.162.10",
	})
	if err := os.WriteFile(cache, data, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_UPDATE_API_URL", "http://127.0.0.1:1/releases/latest")
	c := doctorUpdateCheck()
	if c.Status != "WARN" || !strings.Contains(c.Detail, "offline") ||
		!strings.Contains(c.Detail, "0.162.10") {
		t.Fatalf("doctor offline=%+v", c)
	}
	// Cold cache: no fetch, named WARN.
	t.Setenv("SHIKARI_UPDATE_CACHE_FILE", filepath.Join(t.TempDir(), "none.json"))
	c = doctorUpdateCheck()
	if c.Status != "WARN" || !strings.Contains(c.Detail, "no cached update check") {
		t.Fatalf("doctor cold=%+v", c)
	}
}

func TestUpdateRoutingLegacyFlags(t *testing.T) {
	// --check mixed with a local flag is a named error, and an
	// unknown GitHub flag errors instead of running anything.
	if err := cmdUpdate([]string{"--local", "--check"}); err == nil ||
		!strings.Contains(err.Error(), "--check-only") {
		t.Fatalf("err=%v", err)
	}
	var out bytes.Buffer
	if err := cmdGitHubUpdate([]string{"--bogus"}, strings.NewReader(""), &out, false); err == nil ||
		!strings.Contains(err.Error(), "unknown flag") {
		t.Fatalf("err=%v", err)
	}
}

func TestValidateDownloadURLPinning(t *testing.T) {
	t.Setenv("SHIKARI_UPDATE_API_URL", "")
	if err := validateDownloadURL("https://github.com/kuh4ff/shikari/releases/download/v0.162.10/x.tar.gz"); err != nil {
		t.Fatal(err)
	}
	if err := validateDownloadURL("https://evil.example/x.tar.gz"); err == nil {
		t.Fatal("non-github host must refuse with default API")
	}
	if err := validateDownloadURL("http://github.com/x.tar.gz"); err == nil {
		t.Fatal("plain http must refuse")
	}
	t.Setenv("SHIKARI_UPDATE_API_URL", "http://127.0.0.1:9999/releases/latest")
	if err := validateDownloadURL("http://127.0.0.1:9999/dl/x.tar.gz"); err != nil {
		t.Fatal(err)
	}
}

// Regression (lane1): one shared validator pinned to github.com
// refused the releases-API call itself, so `shikari update
// --check` with the default endpoint always failed with
// "refusing asset host api.github.com (expected github.com)".
// The API host and the asset host are pinned separately now.
func TestValidateAPIURLDefaultHostRegression(t *testing.T) {
	t.Setenv("SHIKARI_UPDATE_API_URL", "")
	if err := validateAPIURL(ghUpdateDefaultAPI); err != nil {
		t.Fatalf("default API URL must validate: %v", err)
	}
	// Asset pin intact: api.github.com is not an asset host,
	// github.com is not an API host, neither accepts strangers.
	if err := validateDownloadURL(ghUpdateDefaultAPI); err == nil {
		t.Fatal("api.github.com must still refuse as an asset host")
	}
	if err := validateAPIURL("https://github.com/repos/kuh4ff/shikari/releases/latest"); err == nil {
		t.Fatal("github.com must refuse as an API host")
	}
	if err := validateAPIURL("https://evil.example/repos/kuh4ff/shikari/releases/latest"); err == nil {
		t.Fatal("stranger API host must refuse")
	}
	if err := validateAPIURL("http://api.github.com/repos/kuh4ff/shikari/releases/latest"); err == nil {
		t.Fatal("plain http API URL must refuse")
	}
	// Mirror override: API pinned to exactly the mirror host.
	t.Setenv("SHIKARI_UPDATE_API_URL", "http://127.0.0.1:9999/releases/latest")
	if err := validateAPIURL("http://127.0.0.1:9999/releases/latest"); err != nil {
		t.Fatal(err)
	}
	if err := validateAPIURL("https://api.github.com/repos/kuh4ff/shikari/releases/latest"); err == nil {
		t.Fatal("API URL off the configured mirror host must refuse")
	}
}

// Redirect hops: github.com asset downloads bounce to GitHub's
// asset CDN — allowed in default mode; any other host refused.
// API hops stay on api.github.com.
func TestValidateUpdateRedirectHosts(t *testing.T) {
	t.Setenv("SHIKARI_UPDATE_API_URL", "")
	for _, ok := range []string{
		"https://github.com/kuh4ff/shikari/releases/download/v0.162.12/x.tar.gz",
		"https://objects.githubusercontent.com/github-production-release-asset/x",
		"https://release-assets.githubusercontent.com/github-production-release-asset/x",
	} {
		if err := validateUpdateRedirect(ghUpdateAsset, ok); err != nil {
			t.Fatalf("asset redirect %s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"https://evil.example/x.tar.gz",
		"https://api.github.com/x.tar.gz",
		"http://objects.githubusercontent.com/x",
	} {
		if err := validateUpdateRedirect(ghUpdateAsset, bad); err == nil {
			t.Fatalf("asset redirect %s must refuse", bad)
		}
	}
	if err := validateUpdateRedirect(ghUpdateAPI, "https://api.github.com/repos/kuh4ff/shikari/releases/latest"); err != nil {
		t.Fatal(err)
	}
	if err := validateUpdateRedirect(ghUpdateAPI, "https://github.com/kuh4ff/shikari"); err == nil {
		t.Fatal("API redirect off api.github.com must refuse")
	}
}

// A mirror asset URL that 302s within the mirror still downloads
// (redirect validation must not break the override path).
func TestGhUpdateGetMirrorRedirect(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/dl/x.tar.gz", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/cdn/x.tar.gz", http.StatusFound)
	})
	mux.HandleFunc("/cdn/x.tar.gz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("archive-bytes"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	t.Setenv("SHIKARI_UPDATE_API_URL", srv.URL+"/releases/latest")
	body, err := ghUpdateGet(context.Background(), ghUpdateAsset, srv.URL+"/dl/x.tar.gz", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "archive-bytes" {
		t.Fatalf("body=%q", body)
	}
}

// Top-level help must describe the GitHub update, not the old
// "no remote update server" local-only text.
func TestUsageUpdateHelpCurrent(t *testing.T) {
	out, err := wkCapture(t, func() error { usage(); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "update    [--check] [--yes]") ||
		!strings.Contains(out, "github.com/kuh4ff/shikari") {
		t.Fatal("usage update entry is not the GitHub release update")
	}
	if strings.Contains(out, "No remote update server") {
		t.Fatal("usage still carries the stale no-remote-server text")
	}
}
