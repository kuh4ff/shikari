package tui

// P0 fix lane A (23 Dec 2026): TUI hunt finished par report
// bundle auto-generate.
//
// Root cause (user run 20261223-181215-muse.ai): the session
// pipeline ran hunt -> validate -> report in one scan goroutine,
// but cmdHunt's hunt-end INTERIM bundle failure returned an
// error after candidates.json was written and the pipeline
// aborted before validate/report. The live screen showed
// "finished" with no report.md, no findings.json, no Downloads
// bundle, and the only TUI actions were a manual [Validate]
// button (validate only, no report after it) and :report (open
// folder only). hunt --tui never ran validate/report at all.
//
// Fix, two layers:
//  1. cmd_tui.go runValidateReportAfterHunt: a hunt/validate
//     error no longer skips the next phase when candidates
//     exist (errors aggregated, named).
//  2. This file: when the live model transitions to finished,
//     if the report artifacts are missing/stale for the current
//     candidates.json, validate -> report (CLI pipeline order)
//     auto-run as background subprocesses of the same binary —
//     the existing report system (cmdReport -> FINAL bundle
//     with multiflow/auto-approve/AI/manual/payable sections +
//     count/freshness asserts), never a second report writer.
//     Async via tea.Cmd (UI never blocks), status on the
//     finished head + footer, failure carries the named phase
//     reason + log path, retry via R key / [Report] button /
//     :reportgen. Double-generate guard: model state machine +
//     artifact freshness + a cross-process lock marker.

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"shikari/core/runlock"
)

// reportAutoState is the auto validate->report state machine.
type reportAutoState int

const (
	reportAutoIdle    reportAutoState = iota // not started (hunt running / not checked yet)
	reportAutoRunning                        // validate or report subprocess in flight
	reportAutoDone                           // artifacts fresh (generated here or by the pipeline)
	reportAutoFailed                         // named failure; R / [Report] retries
	reportAutoSkipped                        // named skip (stopped/detached/no candidates)
)

// reportAutoPhaseMsg reports one subprocess phase finishing.
// phase is "validate" or "report"; err is nil on a clean exit.
type reportAutoPhaseMsg struct {
	phase string
	err   error
}

// reportAutoExe is the binary the validate/report subprocesses
// run (the same shikari binary as the TUI, like startValidate).
// A var so tests can point it at a fake.
var reportAutoExe = os.Executable

// reportAutoLockName is the cross-process double-generate
// marker in the run dir (same family as .shikari-run.lock,
// which only hunt acquires — validate/report take no lock, so
// two TUIs on one dir could otherwise double-generate).
const reportAutoLockName = ".shikari-report-auto.lock"

// reportAutoLockStaleAfter bounds the marker: a TUI killed
// mid-generation leaves it behind; after this age a retry may
// replace it (named in the status line). Validate re-probing a
// large candidate set is the long pole, hence hours, not minutes.
const reportAutoLockStaleAfter = 2 * time.Hour

// reportArtifactsFresh reports whether validate+report+bundle
// already ran for the current candidates.json: findings.json
// (validate output), reports/report.md (report output) and
// reports/bundle.json (FINAL bundle proof, bundle dir present
// on disk) all exist and are at least as new as
// candidates.json. Report P0 (24 Dec 2026 vercel run): the
// old check stopped at report.md, so a failed Downloads
// bundle still read "report bundle: ready" on the finished
// screen. Bundle proof is now part of fresh; a newer
// reports/bundle-error.txt means not fresh (auto report-only
// retry, validate stays fresh so no new probes).
func reportArtifactsFresh(dir string) bool {
	cand, err := os.Stat(filepath.Join(dir, "candidates.json"))
	if err != nil {
		return false
	}
	for _, rel := range []string{"findings.json", filepath.Join("reports", "report.md")} {
		info, err := os.Stat(filepath.Join(dir, rel))
		if err != nil || info.ModTime().Before(cand.ModTime()) {
			return false
		}
	}
	proofPath := filepath.Join(dir, "reports", "bundle.json")
	proofInfo, err := os.Stat(proofPath)
	if err != nil || proofInfo.ModTime().Before(cand.ModTime()) {
		return false
	}
	if errInfo, err := os.Stat(filepath.Join(dir, "reports", "bundle-error.txt")); err == nil && errInfo.ModTime().After(proofInfo.ModTime()) {
		return false
	}
	data, err := os.ReadFile(proofPath)
	if err != nil {
		return false
	}
	var proof struct {
		BundleDir string `json:"bundle_dir"`
		Final     bool   `json:"final"`
	}
	if json.Unmarshal(data, &proof) != nil || !proof.Final || proof.BundleDir == "" {
		return false
	}
	if _, err := os.Stat(filepath.Join(proof.BundleDir, "report.md")); err != nil {
		return false
	}
	return true
}

// reportBundleProofFresh is the no-candidates proof
// (NEXT27-FE): report.md + FINAL bundle.json + bundle dir on
// disk, with no findings/candidates freshness to compare —
// validate never ran because there was nothing to validate.
func reportBundleProofFresh(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, "reports", "report.md")); err != nil {
		return false
	}
	proofPath := filepath.Join(dir, "reports", "bundle.json")
	proofInfo, err := os.Stat(proofPath)
	if err != nil {
		return false
	}
	if errInfo, err := os.Stat(filepath.Join(dir, "reports", "bundle-error.txt")); err == nil && errInfo.ModTime().After(proofInfo.ModTime()) {
		return false
	}
	data, err := os.ReadFile(proofPath)
	if err != nil {
		return false
	}
	var proof struct {
		BundleDir string `json:"bundle_dir"`
		Final     bool   `json:"final"`
	}
	if json.Unmarshal(data, &proof) != nil || !proof.Final || proof.BundleDir == "" {
		return false
	}
	_, err = os.Stat(filepath.Join(proof.BundleDir, "report.md"))
	return err == nil
}

// validateArtifactsFresh reports whether validate already ran
// for the current candidates.json (findings.json at least as
// new). When true, generation is report-only — e.g. the manual
// [Validate] button just ran, or a retry after report failed.
func validateArtifactsFresh(dir string) bool {
	cand, err := os.Stat(filepath.Join(dir, "candidates.json"))
	if err != nil {
		return false
	}
	info, err := os.Stat(filepath.Join(dir, "findings.json"))
	return err == nil && !info.ModTime().Before(cand.ModTime())
}

// ReportAutoRunning reports whether the async validate->report
// generation is still in flight. runWithLive uses it on exit:
// quitting the finished screen mid-generation must name the
// bundle INTERIM, never let the earlier FINAL claim stand.
func (m LiveModel) ReportAutoRunning() bool {
	return m.reportAutoState == reportAutoRunning
}

// reportAutoStatusLine is the one status line shown on the
// finished head (and mirrored into lastAction on transitions).
func (m LiveModel) reportAutoStatusLine() string {
	switch m.reportAutoState {
	case reportAutoRunning:
		return "report bundle: generating — " + m.reportAutoPhase + " running (async, keys live; log: report-auto-tui.log)"
	case reportAutoDone:
		return "report bundle: ready — " + m.reportAutoDetail
	case reportAutoFailed:
		return "report bundle: FAILED — " + m.reportAutoDetail + " · press R or [Report] to retry"
	case reportAutoSkipped:
		return "report bundle: skipped — " + m.reportAutoDetail + " · press R or [Report] to generate"
	default:
		if m.finished {
			return "report bundle: not generated yet · press R or [Report] to generate"
		}
		return "report bundle: auto-generates when the hunt finishes"
	}
}

// onHuntFinished is the single finished transition (every
// checkDone site routes here): record the outcome, then
// auto-start validate->report when the artifacts are
// missing/stale. Returns the async generation cmd, or nil when
// the guard says the report already exists / must not run.
// Only the first transition acts (double-generate guard).
func (m *LiveModel) onHuntFinished(err error) tea.Cmd {
	if m.finished {
		return nil
	}
	m.finished, m.runErr = true, err
	if m.stopped || m.detach {
		// Ctrl+C stop: partial results, user chose to end it.
		// Detach: the detached pipeline child runs
		// validate/report itself. Either way no auto spawn;
		// R still generates on demand.
		reason := "hunt detached (background pipeline generates it)"
		if m.stopped {
			reason = "hunt stopped by user"
		}
		m.reportAutoState = reportAutoSkipped
		m.reportAutoDetail = reason
		return nil
	}
	return m.startReportAuto(false)
}

// canGenerateReport gates manual generation (R / [Report] /
// :reportgen): a finished hunt, or a standalone `tui live`
// view of a dir with no live scan marker. A hunt still running
// in this TUI (doneCh pending) never generates — validate
// would race the hunt's candidates.json writes.
func (m LiveModel) canGenerateReport() bool {
	if m.finished {
		return true
	}
	if m.doneCh != nil {
		return false
	}
	// NEXT24: a dead hunt's leftover .running must not block
	// report generation forever - pid liveness decides.
	live, _ := runlock.Liveness(m.dir)
	return live != "running"
}

// startReportAuto begins async validate->report generation
// (report-only when validate artifacts are already fresh).
// manual=true is the R/[Report] retry: it may regenerate even
// when artifacts look fresh (e.g. the bundle write failed
// after reports/report.md landed). Auto (manual=false) never
// regenerates fresh artifacts. Returns nil cmd when the guard
// refuses, with the named reason in the status fields.
func (m *LiveModel) startReportAuto(manual bool) tea.Cmd {
	if m.reportAutoState == reportAutoRunning || m.validating {
		m.lastAction = "report bundle: generation already running (double-generate guard)"
		return nil
	}
	if _, err := os.Stat(filepath.Join(m.dir, "candidates.json")); err != nil {
		// NEXT27-FE: no candidates.json (discover died on an
		// unreachable target) used to skip the bundle and
		// print "press R to generate" — but R re-entered this
		// same guard, a dead key. The report command handles
		// a missing candidates file honestly (coverage names
		// the phase not run), and the NOT PROBED bundle is
		// exactly what the user needs. Report-only, validate
		// named-skipped.
		if err := acquireReportAutoLock(m.dir); err != nil {
			m.reportAutoState = reportAutoFailed
			m.reportAutoDetail = err.Error()
			m.lastAction = m.reportAutoStatusLine()
			return nil
		}
		m.reportAutoErrs = nil
		m.reportAutoState = reportAutoRunning
		m.reportAutoPhase = "report"
		m.lastAction = "report bundle: generating — report running (no candidates.json: validate skipped, bundle records the run truth)"
		return m.reportAutoCmd("report")
	}
	if !manual && reportArtifactsFresh(m.dir) {
		m.reportAutoState = reportAutoDone
		m.reportAutoDetail = "validate + report + FINAL bundle already ran in the pipeline (findings.json + reports/report.md + reports/bundle.json proof fresh)"
		m.lastAction = m.reportAutoStatusLine()
		return nil
	}
	if err := acquireReportAutoLock(m.dir); err != nil {
		m.reportAutoState = reportAutoFailed
		m.reportAutoDetail = err.Error()
		m.lastAction = m.reportAutoStatusLine()
		return nil
	}
	m.reportAutoErrs = nil
	m.reportAutoState = reportAutoRunning
	if validateArtifactsFresh(m.dir) && !manual {
		// Validate already done for these candidates (manual
		// [Validate] or pipeline); only the report is missing.
		m.reportAutoPhase = "report"
		m.lastAction = "report bundle: generating — report running (validate already fresh)"
		return m.reportAutoCmd("report")
	}
	// Manual retry re-runs validate too when findings are stale;
	// when findings are fresh a report-only retry is enough and
	// sends no new probes.
	if manual && validateArtifactsFresh(m.dir) {
		m.reportAutoPhase = "report"
		m.lastAction = "report bundle: regenerating — report running (validate already fresh)"
		return m.reportAutoCmd("report")
	}
	m.reportAutoPhase = "validate"
	m.validating = true
	m.lastAction = "report bundle: generating — validate running, then report"
	return m.reportAutoCmd("validate")
}

// reportAutoCmd spawns one phase subprocess (cwd = run dir, so
// config/scope.yaml + artifacts resolve exactly like the CLI
// pipeline's bare validate/report) and delivers its exit as a
// reportAutoPhaseMsg. Validate inherits this run's recorded
// --auto-approve/--aggressive from run-manifest.json — the
// user's own per-run opt-in for this hunt, never a saved
// consent. Report is bare `report` (Downloads/SHIKARI FINAL
// bundle), never --run (which would park the bundle under
// <run>/reports-bundle).
func (m LiveModel) reportAutoCmd(phase string) tea.Cmd {
	dir := m.dir
	return func() tea.Msg {
		exe, err := reportAutoExe()
		if err != nil {
			return reportAutoPhaseMsg{phase: phase, err: fmt.Errorf("locate shikari binary: %w", err)}
		}
		logPath := filepath.Join(dir, "report-auto-tui.log")
		logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return reportAutoPhaseMsg{phase: phase, err: fmt.Errorf("open %s: %w", logPath, err)}
		}
		defer logFile.Close()
		args := []string{phase}
		if phase == "validate" {
			args = append(args, validateArgsFromManifest(dir)...)
		}
		fmt.Fprintf(logFile, "\n=== report-auto %s: %s %s (cwd %s) ===\n",
			time.Now().Format(time.RFC3339), exe, strings.Join(args, " "), dir)
		cmd := exec.Command(exe, args...)
		cmd.Dir = dir
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		if err := cmd.Run(); err != nil {
			return reportAutoPhaseMsg{phase: phase, err: fmt.Errorf("%s: %w — %s (log: report-auto-tui.log)",
				phase, err, logTailReason(logPath))}
		}
		return reportAutoPhaseMsg{phase: phase}
	}
}

// handleReportAutoPhase advances the state machine on a phase
// exit: validate (pass or fail) always continues to report —
// CLI pipeline order, a validate failure never skips the
// report. Report exit settles done/failed with every phase
// error named, releases the lock, and refreshes the summary.
func (m *LiveModel) handleReportAutoPhase(msg reportAutoPhaseMsg) tea.Cmd {
	if msg.err != nil {
		m.reportAutoErrs = append(m.reportAutoErrs, msg.err.Error())
	}
	if msg.phase == "validate" {
		m.validating = false
		m.reportAutoPhase = "report"
		if msg.err != nil {
			m.lastAction = "report bundle: validate failed (named in log) — report still running"
		} else {
			m.lastAction = "report bundle: validate done — report running"
		}
		m.sum = LoadSummary(m.dir)
		m.refreshExtras()
		return m.reportAutoCmd("report")
	}
	// Report phase settled.
	releaseReportAutoLock(m.dir)
	m.reportAutoPhase = ""
	m.sum = LoadSummary(m.dir)
	m.refreshExtras()
	m.readEvents()
	m.refreshLogViewport()
	m.clampSelections()
	proofFresh := reportArtifactsFresh(m.dir)
	if _, err := os.Stat(filepath.Join(m.dir, "candidates.json")); err != nil {
		proofFresh = reportBundleProofFresh(m.dir)
	}
	if len(m.reportAutoErrs) == 0 && !proofFresh {
		// Exit 0 is not proof (audit 24 Dec 2026): the report
		// subprocess can succeed while the FINAL bundle proof
		// is missing/stale or bundle-error.txt is newer. Never
		// claim "ready" without the freshness proof the auto
		// start guard itself requires.
		m.reportAutoErrs = append(m.reportAutoErrs,
			"report exited 0 but bundle proof not fresh (findings.json + reports/report.md + reports/bundle.json FINAL bundle) — see report-auto-tui.log")
	}
	if len(m.reportAutoErrs) > 0 {
		m.reportAutoState = reportAutoFailed
		m.reportAutoDetail = strings.Join(m.reportAutoErrs, "; ")
		m.lastAction = m.reportAutoStatusLine()
		m.toasts.PushError("report bundle failed — press R to retry", "", "")
	} else {
		m.reportAutoState = reportAutoDone
		m.reportAutoDetail = "validate + report done (Downloads/SHIKARI bundle; :report opens it)"
		m.lastAction = m.reportAutoStatusLine()
		m.toasts.PushSuccess("report bundle ready")
	}
	return m.toasts.TickCmd()
}

// validateArgsFromManifest reads this run's recorded opt-ins
// (run-manifest.json auto_approve/aggressive, written by
// writeRunManifest) so the auto validate runs under the same
// per-run choices as the hunt. Missing/unreadable manifest =
// plain validate (gates deny non-interactively, named in log).
func validateArgsFromManifest(dir string) []string {
	data, err := os.ReadFile(filepath.Join(dir, "run-manifest.json"))
	if err != nil {
		return nil
	}
	var man struct {
		AutoApprove bool `json:"auto_approve"`
		Aggressive  bool `json:"aggressive"`
	}
	if json.Unmarshal(data, &man) != nil {
		return nil
	}
	var args []string
	if man.Aggressive {
		args = append(args, "--aggressive")
	}
	if man.AutoApprove {
		args = append(args, "--auto-approve")
	}
	return args
}

// acquireReportAutoLock takes the cross-process marker
// (O_EXCL). A fresh marker refuses with the holder named; a
// stale one (killed TUI) is replaced.
func acquireReportAutoLock(dir string) error {
	path := filepath.Join(dir, reportAutoLockName)
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err == nil {
			fmt.Fprintf(f, "pid %d started %s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339))
			_ = f.Close()
			return nil
		}
		if !os.IsExist(err) {
			return fmt.Errorf("report-auto lock: %w", err)
		}
		// NEXT22: a marker whose holder pid is dead is stale
		// NOW, not after the 2h window — a TUI quit/killed
		// mid-generation left report FAILED with a 2h retry
		// wait even though nothing was generating.
		if pid, ok := runlock.LockFilePID(path); ok && pid != os.Getpid() && !runlock.PidAlive(pid) {
			_ = os.Remove(path)
			continue
		}
		info, statErr := os.Stat(path)
		if statErr == nil && time.Since(info.ModTime()) > reportAutoLockStaleAfter {
			_ = os.Remove(path) // stale marker from a killed TUI; retry once
			continue
		}
		holder := ""
		if data, rerr := os.ReadFile(path); rerr == nil {
			holder = " (" + strings.TrimSpace(string(data)) + ")"
		}
		return fmt.Errorf("report generation already running for this run dir%s — double-generate guard; wait for it or retry after %s",
			holder, reportAutoLockStaleAfter)
	}
	return fmt.Errorf("report-auto lock: could not acquire %s", path)
}

func releaseReportAutoLock(dir string) {
	_ = os.Remove(filepath.Join(dir, reportAutoLockName))
}

// logTailReason extracts the most useful named reason from the
// phase log tail (the last ERROR/report-bundle line), so the
// finished screen names the failure, not just "exit status 1".
func logTailReason(logPath string) string {
	// Bounded tail read: the log appends across retries and
	// must not be slurped whole on the UI goroutine.
	f, err := os.Open(logPath)
	if err != nil {
		return "no log detail"
	}
	defer f.Close()
	var data []byte
	if info, err := f.Stat(); err == nil && info.Size() > 64<<10 {
		if _, err := f.Seek(info.Size()-(64<<10), 0); err == nil {
			data, err = io.ReadAll(f)
		}
	}
	if data == nil {
		data, err = io.ReadAll(f)
	}
	if err != nil {
		return "no log detail"
	}
	lines := strings.Split(string(data), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if strings.Contains(line, "ERROR") || strings.Contains(line, "report bundle failed") ||
			strings.Contains(line, "bundle count assertion") || strings.Contains(line, "bundle freshness") {
			if len(line) > 160 {
				line = line[:160] + "…"
			}
			return line
		}
	}
	for i := len(lines) - 1; i >= 0; i-- {
		if line := strings.TrimSpace(lines[i]); line != "" && !strings.HasPrefix(line, "===") {
			if len(line) > 160 {
				line = line[:160] + "…"
			}
			return line
		}
	}
	return "no log detail"
}
