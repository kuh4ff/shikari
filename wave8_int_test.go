package main

// Wave8 integrator tests: bundle placeholder scan + honest rc
// helpers, validate needs-review classification, external tail
// scope, report --dir bundle root, graph home resolution.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWave8BundleScanPlaceholdersPass(t *testing.T) {
	pass := []string{
		"cookie: [COOKIE-REDACTED]",
		"cookie:[COOKIE-REDACTED]",
		"Cookie: lab_session=[COOKIE-REDACTED]; Path=/",
		"cookie:lab_session=",
		"authorization: [REDACTED]",
		"api_key=[KEY-REDACTED]",
		"session_token: [TOKEN-REDACTED]",
		// PDF wrap split inside the placeholder.
		"cookie: [COOKIE-\nREDACTED]",
	}
	for _, s := range pass {
		if err := scanBundleBytes("logs.pdf", []byte(s)); err != nil {
			t.Errorf("scan should pass placeholder %q: %v", s, err)
		}
	}
	fail := []string{
		"cookie: lab_session=synthetic0123456789abcdef",
		"api_key=AbC123xYz987654",
		"password=Hunter2x9z8y7",
	}
	for _, s := range fail {
		err := scanBundleBytes("logs.pdf", []byte(s))
		if err == nil {
			t.Errorf("scan should fail secret-shaped %q", s)
		} else if strings.Contains(err.Error(), "synthetic0123") || strings.Contains(err.Error(), "AbC123") {
			t.Errorf("scan error must withhold the value: %v", err)
		}
	}
}

func TestWave8BundleWithCookieLogLines(t *testing.T) {
	run := writeBundleFixture(t, "")
	// A log line carrying a redacted cookie, like a sessions run.
	events := "{\"step\":\"hunt\",\"item\":\"a01\",\"status\":\"done\",\"detail\":\"cookie: [COOKIE-REDACTED] session checked\"}\n"
	if err := os.WriteFile(filepath.Join(run, "events.jsonl"), []byte(events), 0o600); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	dir, err := generateReportBundle(bundleOptions{RunDir: run, OutRoot: out})
	if err != nil {
		t.Fatalf("bundle with cookie log lines must succeed: %v", err)
	}
	for _, name := range []string{"main-report.pdf", "logs.pdf", "how-it-worked.pdf", "index.html", "manifest.json", "SHA256SUMS"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
	}
}

func TestWave8BundleOutRootScratchStaysScratch(t *testing.T) {
	t.Setenv("SHIKARI_DOWNLOADS_DIR", "")
	if got := bundleOutRootFor([]string{"--dir", "scratch"}, "scratch"); got != filepath.Join("scratch", "reports-bundle") {
		t.Errorf("explicit --dir root = %q, want scratch/reports-bundle", got)
	}
	if got := bundleOutRootFor(nil, "."); got != "" {
		t.Errorf("bare report root = %q, want Downloads (\"\")", got)
	}
	t.Setenv("SHIKARI_DOWNLOADS_DIR", filepath.Join(t.TempDir(), "dl"))
	if got := bundleOutRootFor([]string{"--dir", "scratch"}, "scratch"); got != "" {
		t.Errorf("explicit Downloads env root = %q, want \"\"", got)
	}
}

func TestWave8ValidateNeedsReviewReason(t *testing.T) {
	needs := []string{
		"re-probe failed: dial tcp 127.0.0.1:18931: connect: connection refused",
		"baseline fetch failed: no such host",
		"error status 503 on re-probe - recorded skip",
		"ssrf: re-probe failed: context deadline exceeded",
	}
	for _, r := range needs {
		if !validateNeedsReviewReason(r) {
			t.Errorf("%q should be needs-review", r)
		}
	}
	rejected := []string{
		"scope-blocked: host example.test is outside scope.yaml",
		"sqli: denied at confirmation gate",
		"not confirmed on re-probe (status 404, blocked=false)",
		"challenge: random id also returns 200",
		"no OAST callback for the fresh token",
	}
	for _, r := range rejected {
		if validateNeedsReviewReason(r) {
			t.Errorf("%q should stay rejected", r)
		}
	}
}

func TestWave8ExternalTailWanted(t *testing.T) {
	if ok, _ := externalTailWanted([]string{"--modules", "a01"}, []string{"a01"}); ok {
		t.Error("a01-only hunt must skip external tail by default")
	}
	if ok, _ := externalTailWanted([]string{"--modules", "a01", "--external"}, []string{"a01"}); !ok {
		t.Error("--external must opt a01-only hunt into the tail")
	}
	if ok, _ := externalTailWanted([]string{"--no-external"}, []string{"a01", "a05"}); ok {
		t.Error("--no-external must skip on any hunt")
	}
	if ok, _ := externalTailWanted(nil, []string{"a01", "a05", "bugclasses"}); !ok {
		t.Error("default hunt must run the tail")
	}
	if ok, _ := externalTailWanted([]string{"--modules", "a01,a05"}, []string{"a01", "a05"}); !ok {
		t.Error("multi-module hunt must run the tail")
	}
}

func TestWave8GraphNoStaleHomeFallback(t *testing.T) {
	// Empty scratch cwd, exe-parent home exists: graph stays in
	// cwd (no stale graph from another run).
	scratch := t.TempDir()
	exeDir := filepath.Join(t.TempDir(), "dist")
	home := filepath.Dir(exeDir)
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "config", "scope.yaml"), []byte("target: example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	target, _ := resolveHomeDir("graph", []string{"--top", "5"}, scratch, exeDir, "", "", "")
	if target != "" {
		t.Errorf("graph resolved home %q from scratch cwd, want stay-in-cwd", target)
	}
	// Explicit env home still wins.
	envHome := t.TempDir()
	target, _ = resolveHomeDir("graph", nil, scratch, exeDir, envHome, "", "")
	if target != envHome {
		t.Errorf("graph with SHIKARI_HOME = %q, want %q", target, envHome)
	}
}
