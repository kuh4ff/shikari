package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Fresh HOME: doctor disk measures nearest existing ancestor,
// same truth as dashboard (NEXT32 Lane A contradiction).
func TestDoctorDiskFreshHomeAncestor(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "a", "b", "c", "shikari")
	if got := nearestExistingAncestor(home); got != base {
		t.Fatalf("ancestor=%s want %s", got, base)
	}
	free, err := diskFreeBytesAt(home)
	if err != nil || free == 0 {
		t.Fatalf("diskFreeBytesAt fresh home: free=%d err=%v", free, err)
	}
	chk := doctorDiskCheck(free, nil)
	if chk.Status == "WARN" && strings.Contains(chk.Detail, "could not be measured") {
		t.Fatalf("fresh HOME still unmeasurable: %+v", chk)
	}
}

// 403 rate-limit is named as rate limit, never offline;
// a transport failure stays offline/unreachable.
func TestUpdateCheckRateLimitVsOffline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", "1893456000")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"API rate limit exceeded"}`))
	}))
	defer srv.Close()
	t.Setenv("SHIKARI_UPDATE_API_URL", srv.URL)
	_, err := fetchLatestRelease(context.Background())
	if err == nil || !strings.Contains(err.Error(), "rate limit") {
		t.Fatalf("want rate-limit named, got %v", err)
	}
	if strings.Contains(err.Error(), "offline or GitHub unreachable") {
		t.Fatalf("rate limit misnamed offline: %v", err)
	}
	if !strings.Contains(err.Error(), "GITHUB_TOKEN") {
		t.Fatalf("no retry guidance: %v", err)
	}

	// Plain 403 without rate-limit evidence is not misnamed.
	if isGitHubRateLimit(403, http.Header{}, []byte("forbidden")) {
		t.Fatal("plain 403 misclassified as rate limit")
	}
	if !isGitHubRateLimit(429, http.Header{}, nil) {
		t.Fatal("429 must be rate limit")
	}

	// Connection failure: offline wording.
	t.Setenv("SHIKARI_UPDATE_API_URL", "http://127.0.0.1:1/releases/latest")
	_, err = fetchLatestRelease(context.Background())
	if err == nil || !strings.Contains(err.Error(), "offline or GitHub unreachable") {
		t.Fatalf("want offline named, got %v", err)
	}
}

// --help mojibake: no double-encoded sequences in main.go.
func TestMainGoNoMojibake(t *testing.T) {
	data, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"â", "Â"} {
		if strings.Contains(string(data), bad) {
			t.Fatalf("main.go still contains mojibake %q", bad)
		}
	}
	if !strings.Contains(string(data), "source->sink") {
		t.Fatal("source->sink ASCII wording missing")
	}
}

// install.sh: latest-resolve failure / garbage redirect /
// garbage pinned version all fail fast named, never build a
// garbage download URL. Stubbed curl, no network.
func TestInstallShVersionFailFast(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sh installer fixture is unix-only")
	}
	run := func(t *testing.T, curlScript string, env ...string) (string, error) {
		t.Helper()
		dir := t.TempDir()
		stub := filepath.Join(dir, "curl")
		if err := os.WriteFile(stub, []byte(curlScript), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "install.sh")
		cmd.Env = append([]string{"PATH=" + dir + ":/usr/bin:/bin", "HOME=" + dir}, env...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// curl resolve fails outright.
	out, err := run(t, "#!/bin/sh\nexit 7\n")
	if err == nil || !strings.Contains(out, "could not resolve latest") {
		t.Fatalf("resolve-fail: err=%v out=%s", err, out)
	}
	if strings.Contains(out, "downloading") {
		t.Fatalf("continued to download after resolve failure:\n%s", out)
	}

	// curl "succeeds" with a garbage redirect (no vX.Y.Z tail).
	out, err = run(t, "#!/bin/sh\necho 'https://github.com/kuh4ff/shikari/releases/latest'\n")
	if err == nil || !strings.Contains(out, "unexpected redirect") {
		t.Fatalf("garbage-redirect: err=%v out=%s", err, out)
	}
	if strings.Contains(out, "downloading") {
		t.Fatalf("built garbage URL:\n%s", out)
	}

	// Garbage pinned version.
	out, err = run(t, "#!/bin/sh\nexit 0\n", "SHIKARI_VERSION=https://evil.example/x")
	if err == nil || !strings.Contains(out, "SHIKARI_VERSION must be X.Y.Z") {
		t.Fatalf("garbage-pinned: err=%v out=%s", err, out)
	}
}
