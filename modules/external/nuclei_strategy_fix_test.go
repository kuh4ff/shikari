// Tests for fix (a): nuclei strategy template path (dry-run 2026-12-03).
// The strategy run selected S97 (misconfiguration) + sev-low + tag-cve
// and nuclei FTL'd with "no templates provided for scan" even though
// the executed -t was absolute: the dist bundle's http/misconfiguration
// resolved as a directory but held no usable templates under those
// filters. The fix: (1) a subdir only resolves when it holds at least
// one template file, across all templates-dir candidates; (2) an FTL
// retries with -tags, then -severity, dropped; (3) the executed argv
// is recorded on the strategy (audit honesty).
package external

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/discovery"
	"shikari/tools"
)

// retryFindingJSONL is the one finding the retry fake writes.
const retryFindingJSONL = "{\"template-id\":\"test-template\",\"matched-at\":\"https://example.test/\",\"info\":{\"name\":\"Test Finding\",\"severity\":\"info\",\"classification\":{\"cwe-id\":[\"CWE-200\"]}}}\n"

func TestResolveNucleiTemplateSubdirRequiresContent(t *testing.T) {
	tdir := t.TempDir()
	// An existing but EMPTY http/misconfiguration dir must not resolve.
	if err := os.MkdirAll(filepath.Join(tdir, "http", "misconfiguration"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := resolveNucleiTemplateSubdir([]string{tdir}, "misconfiguration"); got != "" {
		t.Errorf("empty subdir resolved to %q, want empty", got)
	}
	// One template file makes it resolvable.
	if err := os.WriteFile(filepath.Join(tdir, "http", "misconfiguration", "test.yaml"), []byte("id: test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(tdir, "http", "misconfiguration")
	if got := resolveNucleiTemplateSubdir([]string{tdir}, "misconfiguration"); got != want {
		t.Errorf("non-empty subdir resolved to %q, want %q", got, want)
	}
	// A non-empty top-level subdir wins over http/ when both exist.
	if err := os.MkdirAll(filepath.Join(tdir, "misconfiguration"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tdir, "misconfiguration", "test.yaml"), []byte("id: test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	want = filepath.Join(tdir, "misconfiguration")
	if got := resolveNucleiTemplateSubdir([]string{tdir}, "misconfiguration"); got != want {
		t.Errorf("top-level subdir resolved to %q, want %q", got, want)
	}
}

func TestNucleiArgvSkipsEmptySubdirForNonEmptyCandidate(t *testing.T) {
	// Dist-like candidate: empty http/misconfiguration, one top-level template.
	dist := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dist, "http", "misconfiguration"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dist, "top.yaml"), []byte("id: top\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Home-like candidate: non-empty http/misconfiguration.
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "http", "misconfiguration"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "http", "misconfiguration", "test.yaml"), []byte("id: test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	strat := &strategy.Strategy{Tool: "nuclei", Picks: map[string]string{
		"template-set": "S97", "severity": "sev-low", "tags": "tag-cve", "input-source": "S66",
	}}
	got := nucleiArgv("/bin/nuclei", []string{dist, home}, "/tmp/targets.txt", "/tmp/nuclei.jsonl", "", core.RunOptions{}, strat, []string{"https://example.test"})
	joined := strings.Join(got, " ")
	if !strings.Contains(joined, "-t "+filepath.Join(home, "http", "misconfiguration")) {
		t.Errorf("strategy argv %q, want -t <home>/http/misconfiguration (dist subdir is empty)", joined)
	}
}

func TestNucleiArgvEmptySubdirFallsBackToWholeDir(t *testing.T) {
	dist := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dist, "http", "misconfiguration"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dist, "top.yaml"), []byte("id: top\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	strat := &strategy.Strategy{Tool: "nuclei", Picks: map[string]string{
		"template-set": "S97", "severity": "sev-low", "tags": "tag-cve", "input-source": "S66",
	}}
	got := nucleiArgv("/bin/nuclei", []string{dist}, "/tmp/targets.txt", "/tmp/nuclei.jsonl", "", core.RunOptions{}, strat, []string{"https://example.test"})
	joined := strings.Join(got, " ")
	if !strings.Contains(joined, "-t "+dist+" ") {
		t.Errorf("strategy argv %q, want -t <whole dist dir> (subdir is empty)", joined)
	}
	if strings.Contains(joined, "http/misconfiguration") {
		t.Errorf("strategy argv %q, must not select the empty subdir", joined)
	}
}

func TestDropNucleiFlag(t *testing.T) {
	base := []string{"/bin/nuclei", "-t", "/tdir", "-severity", "low", "-tags", "cve", "-l", "/tmp/targets.txt"}
	if got := dropNucleiFlag(base, "-tags"); strings.Join(got, " ") != "/bin/nuclei -t /tdir -severity low -l /tmp/targets.txt" {
		t.Errorf("drop -tags: %q", got)
	}
	if got := dropNucleiFlag(base, "-severity"); strings.Join(got, " ") != "/bin/nuclei -t /tdir -tags cve -l /tmp/targets.txt" {
		t.Errorf("drop -severity: %q", got)
	}
	if got := dropNucleiFlag(base, "-missing"); strings.Join(got, " ") != strings.Join(base, " ") {
		t.Errorf("drop missing flag changed argv: %q", got)
	}
	eq := []string{"/bin/nuclei", "-tags=cve", "-l", "/tmp/targets.txt"}
	if got := dropNucleiFlag(eq, "-tags"); strings.Join(got, " ") != "/bin/nuclei -l /tmp/targets.txt" {
		t.Errorf("drop -tags=cve: %q", got)
	}
	// The input argv is never mutated.
	if strings.Join(base, " ") != "/bin/nuclei -t /tdir -severity low -tags cve -l /tmp/targets.txt" {
		t.Errorf("dropNucleiFlag mutated its input: %q", base)
	}
}

func TestSetNucleiOutFile(t *testing.T) {
	base := []string{"/bin/nuclei", "-jsonl", "-o", "/tmp/a.jsonl", "-silent"}
	got := setNucleiOutFile(base, "/tmp/b.jsonl")
	if strings.Join(got, " ") != "/bin/nuclei -jsonl -o /tmp/b.jsonl -silent" {
		t.Errorf("set -o: %q", got)
	}
	if base[3] != "/tmp/a.jsonl" {
		t.Errorf("setNucleiOutFile mutated its input: %q", base)
	}
	if got := setNucleiOutFile([]string{"/bin/nuclei", "-silent"}, "/tmp/b.jsonl"); strings.Join(got, " ") != "/bin/nuclei -silent" {
		t.Errorf("set -o with no -o flag: %q", got)
	}
}

func TestIsNoTemplatesFTL(t *testing.T) {
	if !isNoTemplatesFTL("[FTL] Could not run nuclei: no templates provided for scan\n") {
		t.Error("FTL text not recognised")
	}
	if isNoTemplatesFTL("nuclei: 0 findings") || isNoTemplatesFTL("") {
		t.Error("non-FTL text recognised as FTL")
	}
}

// fakeNucleiRetry plants a fake nuclei binary + a templates dir for
// the retry tests. The fake fails with the no-templates FTL while
// its argv carries -tags, and succeeds (one canned finding) once
// -tags is gone. Mode "always-fail" fails every call with unrelated
// stderr (the no-retry control). The templates dir holds one
// top-level template and an EMPTY http/misconfiguration subdir, so
// the strategy run must fall back to the whole dir, never the
// empty subdir. It returns the argv capture path.
func fakeNucleiRetry(t *testing.T, mode string) (toolsDir, templatesDir, capture string) {
	t.Helper()
	dir := t.TempDir()
	toolsDir = filepath.Join(dir, "tools")
	templatesDir = filepath.Join(dir, "templates")
	if err := os.MkdirAll(toolsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(templatesDir, "http", "misconfiguration"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(templatesDir, "test.yaml"), []byte("id: test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	capture = filepath.Join(dir, "nuclei-argv.txt")
	canned := filepath.Join(dir, "nuclei-canned.jsonl")
	if err := os.WriteFile(canned, []byte(retryFindingJSONL), 0o644); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho \"argv: $@\" >> \"$NUCLEI_CAPTURE\"\nif [ \"$NUCLEI_FAKE_MODE\" = \"always-fail\" ]; then echo boom >&2; exit 1; fi\nfor a in \"$@\"; do if [ \"$a\" = \"-tags\" ]; then echo \"[FTL] Could not run nuclei: no templates provided for scan\"; exit 1; fi; done\nout=\"\"\nprev=\"\"\nfor a in \"$@\"; do if [ \"$prev\" = \"-o\" ]; then out=\"$a\"; fi; prev=\"$a\"; done\nif [ -n \"$out\" ]; then printf '%s\\n' '{\"template-id\":\"test-template\",\"matched-at\":\"https://example.test/\",\"info\":{\"name\":\"Test Finding\",\"severity\":\"info\",\"classification\":{\"cwe-id\":[\"CWE-200\"]}}}' > \"$out\"; fi\n"
	if err := os.WriteFile(filepath.Join(toolsDir, "nuclei"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	bat := "@echo off\necho argv: %* >> \"%NUCLEI_CAPTURE%\"\nif \"%NUCLEI_FAKE_MODE%\"==\"always-fail\" (\n  echo boom 1>&2\n  exit /b 1\n)\necho %* | findstr /C:\"-tags\" >nul\nif %ERRORLEVEL%==0 (\n  echo [FTL] Could not run nuclei: no templates provided for scan\n  exit /b 1\n)\nset \"out=\"\nset \"prev=\"\n:argloop\nif \"%~1\"==\"\" goto argdone\nif \"%prev%\"==\"-o\" set \"out=%~1\"\nset \"prev=%~1\"\nshift\ngoto argloop\n:argdone\nif defined out copy /y \"%NUCLEI_CANNED%\" \"%out%\" >nul\nexit /b 0\n"
	bat = strings.ReplaceAll(bat, "\n", "\r\n")
	if err := os.WriteFile(filepath.Join(toolsDir, "nuclei.bat"), []byte(bat), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_TOOLS_DIR", toolsDir)
	t.Setenv(tools.BundledDirEnv, toolsDir)
	t.Setenv("SHIKARI_TEMPLATES_DIR", templatesDir)
	t.Setenv("NUCLEI_CAPTURE", capture)
	t.Setenv("NUCLEI_CANNED", canned)
	t.Setenv("NUCLEI_FAKE_MODE", mode)
	return toolsDir, templatesDir, capture
}

func retryInventory() discovery.Inventory {
	return discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "https://example.test/", Kind: "page"},
	}}
}

func retryStrat() *strategy.Strategy {
	return &strategy.Strategy{Tool: "nuclei", Picks: map[string]string{
		"template-set": "S97", "severity": "sev-low", "tags": "tag-cve", "input-source": "S66",
	}}
}

func readCaptureLines(t *testing.T, capture string) []string {
	t.Helper()
	data, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func TestRunNucleiStrategyRetriesOnNoTemplates(t *testing.T) {
	_, _, capture := fakeNucleiRetry(t, "ftl-on-tags")
	strat := retryStrat()
	cands, skip, err := RunNucleiStrategy(retryInventory(), "", core.RunOptions{}, strat)
	if err != nil || (skip != "" && !strings.Contains(skip, "WARNING")) {
		t.Fatalf("retry run: err=%v skip=%q", err, skip)
	}
	if len(cands) != 1 {
		t.Fatalf("retry run: %d candidates, want 1", len(cands))
	}
	lines := readCaptureLines(t, capture)
	if len(lines) != 2 {
		t.Fatalf("retry run: %d nuclei invocation(s), want 2 (FTL then relaxed)", len(lines))
	}
	if !strings.Contains(lines[0], "-tags cve") {
		t.Errorf("attempt 1 argv %q, want -tags cve (the failing filter set)", lines[0])
	}
	if strings.Contains(lines[1], "-tags") {
		t.Errorf("attempt 2 argv %q, want no -tags (relaxed)", lines[1])
	}
	for _, l := range lines {
		if strings.Contains(l, "http/misconfiguration") {
			t.Errorf("argv used the empty http/misconfiguration subdir: %q", lines)
		}
	}
	if strat.ExecutedArgv == nil || len(strat.ExecutedArgv) == 0 {
		t.Fatal("strat.ExecutedArgv not recorded")
	}
	joined := strings.Join(strat.ExecutedArgv, " ")
	if strings.Contains(joined, "-tags") {
		t.Errorf("ExecutedArgv %q, want no -tags (final attempt)", joined)
	}
	if !strings.Contains(joined, "-severity low") {
		t.Errorf("ExecutedArgv %q, want -severity low kept (only -tags relaxed)", joined)
	}
}

func TestRunNucleiStrategyNoRetryOnOtherErrors(t *testing.T) {
	_, _, capture := fakeNucleiRetry(t, "always-fail")
	strat := retryStrat()
	cands, _, err := RunNucleiStrategy(retryInventory(), "", core.RunOptions{}, strat)
	if err == nil {
		t.Fatal("other-error run: want an error, got nil")
	}
	if len(cands) != 0 {
		t.Fatalf("other-error run: %d candidates, want 0", len(cands))
	}
	lines := readCaptureLines(t, capture)
	if len(lines) != 1 {
		t.Fatalf("other-error run: %d invocation(s), want exactly 1 (no retry)", len(lines))
	}
	if !strings.Contains(lines[0], "-tags cve") {
		t.Errorf("attempt argv %q, want the original filter set (no relaxation)", lines[0])
	}
	if !strings.Contains(strings.Join(strat.ExecutedArgv, " "), "-tags cve") {
		t.Errorf("ExecutedArgv %q, want the original argv (no relaxation attempted)", strings.Join(strat.ExecutedArgv, " "))
	}
}
