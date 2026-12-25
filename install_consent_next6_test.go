package main

// Next6 TUI consent card: bina consent download 0 wala
// raasta (--no-install), Yes sirf --yes (approve gate
// kabhi nahi), pehle-se-jawab/env-off par card nahi.

import (
	"errors"
	"strings"
	"testing"

	"shikari/tools"
)

func TestTUIInstallConsentCardNext6(t *testing.T) {
	consentTestEnv(t)
	oldAsk := tuiConsentAsk
	t.Cleanup(func() { tuiConsentAsk = oldAsk })

	// Subset unew,gau missing hai (PATH khaali, bundled khaali).
	args := []string{"--install-tools", "unew,gau"}

	tuiConsentAsk = func(title string) (bool, error) {
		if !strings.Contains(title, "Install 2 missing tool(s)") ||
			!strings.Contains(title, "approve gates") {
			t.Errorf("card title galat: %q", title)
		}
		return false, nil
	}
	if got := askTUIInstallConsent(args); got != "no" {
		t.Fatalf("card No -> %q, want no", got)
	}
	if out := applyTUIInstallConsent(args, "no"); !hasFlag(out, "--no-install") || hasFlag(out, "--yes") {
		t.Fatalf("no apply galat: %v", out)
	}

	tuiConsentAsk = func(string) (bool, error) { return true, nil }
	if got := askTUIInstallConsent(args); got != "yes" {
		t.Fatalf("card Yes -> %q, want yes", got)
	}
	out := applyTUIInstallConsent([]string{"--safe"}, "yes")
	if !hasFlag(out, "--yes") || hasFlag(out, "--auto-approve") ||
		hasFlag(out, "--approve") || hasFlag(out, "--payloads") {
		t.Fatalf("yes apply approve gate chhu gaya: %v", out)
	}

	// Esc/error = No (fail-closed, download 0).
	tuiConsentAsk = func(string) (bool, error) { return false, errors.New("esc") }
	if got := askTUIInstallConsent(args); got != "no" {
		t.Fatalf("card error -> %q, want no", got)
	}

	// Jawab pehle se / env off: card puchega hi nahi.
	tuiConsentAsk = func(string) (bool, error) {
		t.Fatal("card nahi puchna tha")
		return false, nil
	}
	if got := askTUIInstallConsent([]string{"--yes"}); got != "" {
		t.Fatalf("--yes pehle se -> %q, want empty", got)
	}
	if got := askTUIInstallConsent([]string{"--no-install"}); got != "" {
		t.Fatalf("--no-install pehle se -> %q, want empty", got)
	}
	t.Setenv("SHIKARI_INSTALL_CONSENT", "off")
	if got := askTUIInstallConsent(args); got != "" {
		t.Fatalf("env off -> %q, want empty", got)
	}
	t.Setenv("SHIKARI_INSTALL_CONSENT", "")

	// Title distinct ginati + estimate label.
	plan := tools.ConsentPlan{
		Native:   []tools.ConsentTool{{Name: "gau"}, {Name: "unew"}},
		EstBytes: 30 << 20,
	}
	title := installConsentCardTitle(plan)
	if !strings.Contains(title, "2 missing") || !strings.Contains(title, "estimate") {
		t.Fatalf("title: %q", title)
	}
}
