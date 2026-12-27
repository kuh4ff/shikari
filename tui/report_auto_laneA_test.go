package tui

// P0 lane A tests: hunt finished -> validate->report auto
// generation (async subprocess sequence), double-generate
// guard, named failure + R retry, validate-fail-still-reports.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
)

// fakeReportExe installs a fake shikari binary: validate writes
// findings.json, report writes reports/report.md, argv is
// appended to calls.log in the cwd. FAIL_VALIDATE / FAIL_REPORT
// marker files in the cwd force that phase to exit 1 with an
// ERROR line (the bundle-assert failure shape).
func fakeReportExe(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
echo "$@" >> calls.log
case "$1" in
validate)
  if [ -f FAIL_VALIDATE ]; then echo "ERROR validate exploded: candidate replay denied"; exit 1; fi
  echo '[]' > findings.json
  echo '[]' > rejected.json
  ;;
report)
  if [ -f FAIL_REPORT ]; then echo "ERROR report bundle failed: bundle count assertion: report.md missing section"; exit 1; fi
  mkdir -p reports bundle-out
  echo '# report' > reports/report.md
  echo '# report' > bundle-out/report.md
  printf '{"bundle_dir":"%s/bundle-out","phase":"report","final":true}\n' "$PWD" > reports/bundle.json
  ;;
esac
exit 0
`
	path := filepath.Join(dir, "fake-shikari")
	if runtime.GOOS == "windows" {
		// Windows cannot exec a sh script; same fake as .bat.
		script = "@echo off\r\necho %*>>calls.log\r\nif \"%1\"==\"validate\" goto validate\r\nif \"%1\"==\"report\" goto report\r\nexit /b 0\r\n:validate\r\nif exist FAIL_VALIDATE goto failvalidate\r\necho []>findings.json\r\necho []>rejected.json\r\nexit /b 0\r\n:failvalidate\r\necho ERROR validate exploded: candidate replay denied\r\nexit /b 1\r\n:report\r\nif exist FAIL_REPORT goto failreport\r\nif not exist reports mkdir reports\r\nif not exist bundle-out mkdir bundle-out\r\necho # report>reports\\report.md\r\necho # report>bundle-out\\report.md\r\nset \"BD=%CD%\\bundle-out\"\r\nset \"BD=%BD:\\=/%\"\r\necho {\"bundle_dir\":\"%BD%\",\"phase\":\"report\",\"final\":true}>reports\\bundle.json\r\nexit /b 0\r\n:failreport\r\necho ERROR report bundle failed: bundle count assertion: report.md missing section\r\nexit /b 1\r\n\r\n"
		path += ".bat"
	}
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	old := reportAutoExe
	reportAutoExe = func() (string, error) { return path, nil }
	t.Cleanup(func() { reportAutoExe = old })
}

// reportAutoFixture is a finished-hunt run dir: candidates
// present, no validate/report artifacts, manifest recording
// the run's auto-approve + aggressive opt-ins.
func reportAutoFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "candidates.json"), []byte(`[{"id":"EV-1"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run-manifest.json"),
		[]byte(`{"auto_approve":true,"aggressive":true,"target":"muse.ai"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// driveReportAuto runs the phase-cmd chain to settle:
// validate cmd -> msg -> Update -> report cmd -> msg -> Update.
func driveReportAuto(t *testing.T, m LiveModel, cmd tea.Cmd) LiveModel {
	t.Helper()
	for cmd != nil {
		msg := cmd()
		if msg == nil {
			break
		}
		var next tea.Cmd
		var model tea.Model
		model, next = m.Update(msg)
		m = model.(LiveModel)
		// Toast tick cmds are not phase cmds; only follow the
		// chain while generation is running.
		if m.reportAutoState != reportAutoRunning {
			break
		}
		cmd = next
	}
	return m
}

func readCalls(t *testing.T, dir string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "calls.log"))
	if err != nil {
		t.Fatalf("calls.log: %v", err)
	}
	lines := strings.FieldsFunc(strings.TrimSpace(string(data)), func(r rune) bool { return r == '\n' })
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], "\r ")
	}
	return lines
}

// The P0 case: hunt finished WITH an error (interim bundle
// failure) and no artifacts — validate then report auto-run in
// CLI order, with the run's recorded opt-ins, and settle done.
func TestReportAutoOnHuntFinishedWithError(t *testing.T) {
	fakeReportExe(t)
	dir := reportAutoFixture(t)
	done := make(chan error, 1)
	m := NewLiveModel(dir, done)
	cmd := m.onHuntFinished(errors.New("session hunt: report bundle failed: interim assert"))
	if cmd == nil {
		t.Fatal("finished with missing artifacts must auto-start generation")
	}
	if m.reportAutoState != reportAutoRunning || m.reportAutoPhase != "validate" {
		t.Fatalf("state=%v phase=%q, want running/validate", m.reportAutoState, m.reportAutoPhase)
	}
	if !strings.Contains(m.reportAutoStatusLine(), "generating") {
		t.Fatalf("status line must show generating: %q", m.reportAutoStatusLine())
	}
	// Double-generate guard while running.
	if again := m.startReportAuto(true); again != nil {
		t.Fatal("second start while running must be refused")
	}
	m = driveReportAuto(t, m, cmd)
	if m.reportAutoState != reportAutoDone {
		t.Fatalf("state=%v detail=%q, want done", m.reportAutoState, m.reportAutoDetail)
	}
	calls := readCalls(t, dir)
	if len(calls) != 2 || calls[0] != "validate --aggressive --auto-approve" || calls[1] != "report" {
		t.Fatalf("calls=%v, want [validate --aggressive --auto-approve, report]", calls)
	}
	if !reportArtifactsFresh(dir) {
		t.Fatal("artifacts must be fresh after generation")
	}
	if _, err := os.Stat(filepath.Join(dir, reportAutoLockName)); !os.IsNotExist(err) {
		t.Fatal("lock marker must be released after generation")
	}
	// Second finished transition is a no-op (guard).
	if cmd := m.onHuntFinished(nil); cmd != nil {
		t.Fatal("second onHuntFinished must not regenerate")
	}
}

// Pipeline already ran validate+report (artifacts fresh):
// finished transition generates nothing.
func TestReportAutoGuardFreshArtifacts(t *testing.T) {
	fakeReportExe(t)
	dir := reportAutoFixture(t)
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "candidates.json"), old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "findings.json"), []byte("[]"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "reports"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "reports", "report.md"), []byte("# r"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Report P0: fresh includes the FINAL bundle proof with
	// the bundle dir present on disk.
	bundleDir := filepath.Join(dir, "bundle-out")
	if err := os.MkdirAll(bundleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "report.md"), []byte("# r"), 0o644); err != nil {
		t.Fatal(err)
	}
	proof := "{\"bundle_dir\":" + strconv.Quote(bundleDir) + ",\"phase\":\"report\",\"final\":true}"
	if err := os.WriteFile(filepath.Join(dir, "reports", "bundle.json"), []byte(proof), 0o644); err != nil {
		t.Fatal(err)
	}
	m := NewLiveModel(dir, make(chan error, 1))
	if cmd := m.onHuntFinished(nil); cmd != nil {
		t.Fatal("fresh artifacts must not regenerate (double-generate guard)")
	}
	if m.reportAutoState != reportAutoDone {
		t.Fatalf("state=%v, want done", m.reportAutoState)
	}
	if _, err := os.Stat(filepath.Join(dir, "calls.log")); !os.IsNotExist(err) {
		t.Fatal("no subprocess may run when artifacts are fresh")
	}
}

// Report phase fails: status names the phase + log reason,
// R retries (report-only, findings fresh) and settles done.
func TestReportAutoFailureNamedAndRetryR(t *testing.T) {
	fakeReportExe(t)
	dir := reportAutoFixture(t)
	if err := os.WriteFile(filepath.Join(dir, "FAIL_REPORT"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := NewLiveModel(dir, make(chan error, 1))
	m = driveReportAuto(t, m, m.onHuntFinished(nil))
	if m.reportAutoState != reportAutoFailed {
		t.Fatalf("state=%v detail=%q, want failed", m.reportAutoState, m.reportAutoDetail)
	}
	line := m.reportAutoStatusLine()
	if !strings.Contains(line, "FAILED") || !strings.Contains(line, "bundle count assertion") ||
		!strings.Contains(line, "press R") {
		t.Fatalf("failure line must name reason + retry key: %q", line)
	}
	if err := os.Remove(filepath.Join(dir, "FAIL_REPORT")); err != nil {
		t.Fatal(err)
	}
	cmd, handled := m.dispatchKeymap("R")
	if !handled || cmd == nil {
		t.Fatalf("R must start retry: handled=%v cmd=%v", handled, cmd)
	}
	m = driveReportAuto(t, m, cmd)
	if m.reportAutoState != reportAutoDone {
		t.Fatalf("after retry state=%v detail=%q, want done", m.reportAutoState, m.reportAutoDetail)
	}
	calls := readCalls(t, dir)
	// validate, report(fail), report(retry) — retry is
	// report-only because findings stayed fresh.
	if len(calls) != 3 || calls[2] != "report" {
		t.Fatalf("calls=%v, want validate,report,report", calls)
	}
}

// Validate fails: report still runs (CLI pipeline order), the
// settle is failed naming validate, report artifact exists.
func TestReportAutoValidateFailStillReports(t *testing.T) {
	fakeReportExe(t)
	dir := reportAutoFixture(t)
	if err := os.WriteFile(filepath.Join(dir, "FAIL_VALIDATE"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := NewLiveModel(dir, make(chan error, 1))
	m = driveReportAuto(t, m, m.onHuntFinished(nil))
	if m.reportAutoState != reportAutoFailed ||
		!strings.Contains(m.reportAutoDetail, "validate") {
		t.Fatalf("state=%v detail=%q, want failed naming validate", m.reportAutoState, m.reportAutoDetail)
	}
	if _, err := os.Stat(filepath.Join(dir, "reports", "report.md")); err != nil {
		t.Fatalf("report must still run after validate failure: %v", err)
	}
	calls := readCalls(t, dir)
	if len(calls) != 2 || calls[1] != "report" {
		t.Fatalf("calls=%v, want validate then report", calls)
	}
}

// No candidates: NEXT27-FE report-only generation (validate
// named-skipped) so an unreachable hunt still gets its NOT
// PROBED bundle; stopped hunt stays a named skip.
func TestReportAutoSkipsNamed(t *testing.T) {
	fakeReportExe(t)
	dir := t.TempDir()
	m := NewLiveModel(dir, make(chan error, 1))
	cmd := m.onHuntFinished(nil)
	if cmd == nil {
		t.Fatal("no candidates must spawn report-only generation")
	}
	m = driveReportAuto(t, m, cmd)
	if calls := readCalls(t, dir); len(calls) != 1 || calls[0] != "report" {
		t.Fatalf("calls=%v, want report only (validate skipped)", calls)
	}

	dir2 := reportAutoFixture(t)
	m2 := NewLiveModel(dir2, make(chan error, 1))
	m2.stopped = true
	if cmd := m2.onHuntFinished(errors.New("stopped")); cmd != nil {
		t.Fatal("stopped hunt must not auto-generate")
	}
	if m2.reportAutoState != reportAutoSkipped ||
		!strings.Contains(m2.reportAutoDetail, "stopped") {
		t.Fatalf("state=%v detail=%q, want stopped skip", m2.reportAutoState, m2.reportAutoDetail)
	}
}

// Cross-process guard: a fresh lock marker refuses generation
// with the holder named.
func TestReportAutoLockGuard(t *testing.T) {
	fakeReportExe(t)
	dir := reportAutoFixture(t)
	// NEXT22: holder pid alive (own pid) — a dead-pid marker is
	// stale and replaced, so the guard test needs a live holder.
	if err := os.WriteFile(filepath.Join(dir, reportAutoLockName),
		[]byte(fmt.Sprintf("pid %d started 2026-12-23T20:25:00Z\n", os.Getpid())), 0o644); err != nil {
		t.Fatal(err)
	}
	m := NewLiveModel(dir, make(chan error, 1))
	m.finished = true
	if cmd := m.startReportAuto(true); cmd != nil {
		t.Fatal("fresh lock marker must refuse generation")
	}
	if m.reportAutoState != reportAutoFailed ||
		!strings.Contains(m.reportAutoDetail, "double-generate guard") ||
		!strings.Contains(m.reportAutoDetail, fmt.Sprintf("pid %d", os.Getpid())) {
		t.Fatalf("state=%v detail=%q, want named lock refusal", m.reportAutoState, m.reportAutoDetail)
	}
}

// Report P0 regression (24 Dec 2026 vercel run): pipeline
// validate+report ran (findings + report.md fresh) but the
// Downloads bundle failed, so no bundle proof exists. The
// finished transition must NOT say ready -- it auto-runs
// report-only (validate fresh, no new probes) to land the
// bundle.
func TestReportAutoBundleMissingRegeneratesReportOnly(t *testing.T) {
	fakeReportExe(t)
	dir := reportAutoFixture(t)
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "candidates.json"), old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "findings.json"), []byte("[]"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "reports"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "reports", "report.md"), []byte("# r"), 0o644); err != nil {
		t.Fatal(err)
	}
	if reportArtifactsFresh(dir) {
		t.Fatal("report.md fresh but bundle proof missing must NOT be fresh (vercel P0)")
	}
	m := NewLiveModel(dir, make(chan error, 1))
	cmd := m.onHuntFinished(nil)
	if cmd == nil {
		t.Fatal("missing bundle must auto-start generation on finished")
	}
	if m.reportAutoState != reportAutoRunning || m.reportAutoPhase != "report" {
		t.Fatalf("state=%v phase=%q, want running/report (validate fresh, no re-probe)", m.reportAutoState, m.reportAutoPhase)
	}
	m = driveReportAuto(t, m, cmd)
	if m.reportAutoState != reportAutoDone {
		t.Fatalf("state=%v detail=%q, want done", m.reportAutoState, m.reportAutoDetail)
	}
	calls := readCalls(t, dir)
	if len(calls) != 1 || calls[0] != "report" {
		t.Fatalf("calls=%v, want [report] only", calls)
	}
	if !reportArtifactsFresh(dir) {
		t.Fatal("artifacts must be fresh once bundle proof lands")
	}
}
