package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Wave8-A: IDOR/sessions is NOT a setup step. It is offered
// per-target after a target is chosen (see cmd_tui.go).
func TestWave8ASetupHasNoSessionsStep(t *testing.T) {
	for _, d := range setupStepDefs {
		if d.ID == "sessions" || strings.Contains(strings.ToLower(d.Title), "idor") {
			t.Fatalf("setup still has IDOR/sessions step: %+v", d)
		}
	}
	steps := setupStepFuncs(t.TempDir(), setupOpts{}, &setupIO{}, newSetupState())
	if _, ok := steps["sessions"]; ok {
		t.Fatal("setup step funcs still include sessions")
	}
	if _, err := parseSetupArgs([]string{"--only", "sessions"}); err == nil ||
		!strings.Contains(err.Error(), "target") {
		t.Fatalf("--only sessions must redirect to target flow, got %v", err)
	}
}

// Setup TUI frame at both sizes: no IDOR step card.
func TestWave8ASetupFrameNoIDOR(t *testing.T) {
	for _, wh := range [][2]int{{80, 24}, {120, 40}} {
		m := newSetupTUIModel(t.TempDir(), newSetupBridge(), newSetupState())
		m.w, m.h = wh[0], wh[1]
		frame := m.View().Content
		t.Logf("setup frame %dx%d:\n%s", wh[0], wh[1], frame)
		for _, bad := range []string{"IDOR test accounts", "test-a + test-b required"} {
			if strings.Contains(frame, bad) {
				t.Fatalf("setup frame %dx%d contains %q", wh[0], wh[1], bad)
			}
		}
		for _, s := range m.steps {
			if s.ID == "sessions" {
				t.Fatalf("setup TUI steps contain sessions at %dx%d", wh[0], wh[1])
			}
		}
	}
}

// Dashboard readiness + doctor: no sessions row/check, and
// missing sessions never make setup incomplete.
func TestWave8ADashboardDoctorNoSessions(t *testing.T) {
	home := t.TempDir()
	st := computeReadiness(home)
	for _, r := range st.Rows {
		if r.ID == "sessions" {
			t.Fatalf("dashboard readiness still has sessions row: %+v", r)
		}
	}
	if strings.Contains(renderReadiness(st), "IDOR test accounts") {
		t.Fatal("dashboard render still shows IDOR test accounts")
	}
	for _, c := range doctorChecks(home, "test", false) {
		if c.Name == "sessions" {
			t.Fatalf("doctor still has sessions check: %+v", c)
		}
	}
}

// Migration: an old setup-state whose ONLY non-terminal step is
// sessions (PENDING or FAIL) loads complete, sessions dropped.
func TestWave8AOldSetupStateMigration(t *testing.T) {
	for _, sessStatus := range []string{"PENDING", "FAIL"} {
		home := t.TempDir()
		if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		b.WriteString(`{"version":1,"complete":false,"steps":{`)
		first := true
		for _, id := range []string{"target", "chrome", "ca", "oast", "keys", "ai", "wsl", "tools", "report"} {
			if !first {
				b.WriteString(",")
			}
			first = false
			b.WriteString(`"` + id + `":{"status":"SKIP"}`)
		}
		b.WriteString(`,"sessions":{"status":"` + sessStatus + `"}}}`)
		if err := os.WriteFile(setupStatePath(home), []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		st, err := loadSetupState(home)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := st.Steps["sessions"]; ok {
			t.Fatalf("old sessions step not dropped (%s)", sessStatus)
		}
		if !st.Complete {
			t.Fatalf("old state with only sessions=%s must be complete: %+v", sessStatus, st.Steps)
		}
		if setupIncomplete(home) {
			t.Fatalf("setupIncomplete true solely due old sessions=%s", sessStatus)
		}
	}
	// Cached readiness with a legacy sessions FAIL row must not
	// keep the dashboard not-ready / visible.
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	legacy := `{"version":1,"updated":"2026-12-15T00:00:00Z","ready":false,"rows":[` +
		`{"id":"scope","title":"Scope","tier":"core","status":"PASS","detail":"ok","unlocks":"x","consequence":"-","checked_at":"2026-12-15T00:00:00Z"},` +
		`{"id":"sessions","title":"IDOR test accounts","tier":"recommended","status":"FAIL","detail":"identical","unlocks":"x","consequence":"y","checked_at":"2026-12-15T00:00:00Z"}]}`
	if err := os.WriteFile(readinessPath(home), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	cached, err := loadReadinessCache(home)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range cached.Rows {
		if r.ID == "sessions" {
			t.Fatal("legacy cached sessions row not filtered")
		}
	}
	if !cached.Ready {
		t.Fatal("legacy sessions FAIL still blocks readiness")
	}
}

// Target flow: capture offer appears only after target chosen,
// names the target + test-a->test-b->optional order, and the
// skip path states the consequence without capturing.
func TestWave8ATargetFlowCaptureOfferAndSkip(t *testing.T) {
	dir := t.TempDir()
	captured := false
	var out strings.Builder
	deps := targetCaptureDeps{
		confirm: func(host string) (bool, error) {
			if host != "example.test" {
				t.Fatalf("confirm host=%q", host)
			}
			return false, nil // skip
		},
		capture: func(string) setupSignal { captured = true; return setupSignal{} },
	}
	if err := promptTargetSessionsWith(dir, "example.test", deps, &out); err != nil {
		t.Fatal(err)
	}
	if captured {
		t.Fatal("capture ran on skip path")
	}
	s := out.String()
	t.Logf("target-flow skip frame:\n%s", s)
	for _, want := range []string{"Target chosen: example.test", "test-a -> test-b", "test-c / test-admin", "Skip consequence", "IDOR/BOLA replay stays blocked", "skipped IDOR capture"} {
		if !strings.Contains(s, want) {
			t.Fatalf("target offer missing %q:\n%s", want, s)
		}
	}
	if strings.Index(s, "Target chosen") > strings.Index(s, "test-a") {
		t.Fatal("capture offered before target shown")
	}
}

// Accept path: guided capture runs exactly once for this
// target's session dir and its signal is shown.
func TestWave8ATargetFlowCaptureAccept(t *testing.T) {
	dir := t.TempDir()
	calls := 0
	var out strings.Builder
	deps := targetCaptureDeps{
		confirm: func(string) (bool, error) { return true, nil },
		capture: func(d string) setupSignal {
			calls++
			if d != dir {
				t.Fatalf("capture dir=%q want %q", d, dir)
			}
			return setupSignal{"sessions", "PASS", "sessions test-a + test-b present and pairwise distinct", ""}
		},
	}
	if err := promptTargetSessionsWith(dir, "example.test", deps, &out); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || !strings.Contains(out.String(), "[PASS] sessions") {
		t.Fatalf("accept path calls=%d out=%s", calls, out.String())
	}
}
