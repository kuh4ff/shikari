package main

// NEXT27-FE root regressions: reachability gate wiring,
// install core choice plumbing, compact first screen.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/tui"
)

func TestReachabilityGateNext27(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"),
		[]byte("target: unreachable.invalid\nin_scope:\n  - unreachable.invalid\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldProbe, oldConfirm := reachabilityProbe, reachabilityConfirm
	t.Cleanup(func() { reachabilityProbe, reachabilityConfirm = oldProbe, oldConfirm })

	// Unreachable + interactive No = do not proceed.
	reachabilityProbe = func(host, seed string) tui.Reachability {
		return tui.Reachability{Host: host, Reason: "dns", Detail: "DNS lookup failed"}
	}
	reachabilityConfirm = func(r tui.Reachability) (bool, error) { return false, nil }
	proceed, err := reachabilityGate(dir, "unreachable.invalid", true)
	if err != nil || proceed {
		t.Fatalf("unreachable+No: proceed=%v err=%v", proceed, err)
	}
	// Unreachable + explicit Yes = proceed (record NOT PROBED).
	reachabilityConfirm = func(r tui.Reachability) (bool, error) { return true, nil }
	proceed, err = reachabilityGate(dir, "unreachable.invalid", true)
	if err != nil || !proceed {
		t.Fatalf("unreachable+Yes: proceed=%v err=%v", proceed, err)
	}
	// Scripted: never prompts, proceeds with warning.
	reachabilityConfirm = func(r tui.Reachability) (bool, error) {
		t.Fatal("scripted gate must not prompt")
		return false, nil
	}
	proceed, err = reachabilityGate(dir, "unreachable.invalid", false)
	if err != nil || !proceed {
		t.Fatalf("scripted unreachable: proceed=%v err=%v", proceed, err)
	}
	// Reachable: no card.
	reachabilityProbe = func(host, seed string) tui.Reachability {
		return tui.Reachability{Host: host, Reachable: true, Status: 200, Detail: "answered HTTP 200"}
	}
	proceed, err = reachabilityGate(dir, "example.com", true)
	if err != nil || !proceed {
		t.Fatalf("reachable: proceed=%v err=%v", proceed, err)
	}
	// Opt-out: no probe at all.
	t.Setenv("SHIKARI_NO_PREFLIGHT", "1")
	reachabilityProbe = func(host, seed string) tui.Reachability {
		t.Fatal("opt-out must not probe")
		return tui.Reachability{}
	}
	proceed, err = reachabilityGate(dir, "example.com", true)
	if err != nil || !proceed {
		t.Fatalf("opt-out: proceed=%v err=%v", proceed, err)
	}
}

func TestInstallCoreChoiceNext27(t *testing.T) {
	out := applyTUIInstallConsent([]string{"--safe"}, "core")
	joined := strings.Join(out, " ")
	if !strings.Contains(joined, "--yes") || !strings.Contains(joined, "--install-tools core") {
		t.Fatalf("core apply: %v", out)
	}
	if strings.Contains(joined, "--approve") || strings.Contains(joined, "--auto-approve") {
		t.Fatalf("core consent touched approve gates: %v", out)
	}
	// Existing subset is never overwritten.
	out = applyTUIInstallConsent([]string{"--install-tools", "gau"}, "core")
	if strings.Count(strings.Join(out, " "), "--install-tools") != 1 {
		t.Fatalf("subset overwritten: %v", out)
	}
}

func TestReadinessCompactFitsNext27(t *testing.T) {
	st := &readinessState{Updated: "2026-12-27T00:00:00Z"}
	for i := 0; i < 11; i++ {
		status := "WARN"
		if i == 1 {
			status = "FAIL"
		}
		st.Rows = append(st.Rows, readinessRow{
			Title: "Item", Tier: "core", Status: status,
			Detail:  strings.Repeat("long detail ", 20),
			Fix:     "shikari setup --only x",
			Unlocks: "u", Consequence: "c",
		})
	}
	out := renderReadinessCompact(st, 120)
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	// title + 11 items + 1 FAIL fix + 2 start-here + readiness
	if len(lines) != 16 {
		t.Fatalf("compact lines=%d want 16:\n%s", len(lines), out)
	}
	if !strings.Contains(lines[0], "welcome") || !strings.Contains(out, "Start here") {
		t.Fatalf("compact missing title/start:\n%s", out)
	}
	for _, l := range lines {
		if len([]rune(l)) > 120 {
			t.Fatalf("line over width: %q", l)
		}
	}
}
