package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// NEXT22: TUI card Yes persist. Detached child fresh process
// hai, card jawab --install-consent yes flag se aata hai;
// us par saved consent banna chahiye (card-yes), aur dobara
// hunt bina prompt saved-consent apply kare. Typed --yes
// akela kabhi persist nahi karta (pin).
func TestCardYesPersistNext22(t *testing.T) {
	consentTestEnv(t)
	old := tuiInstallConsent
	tuiInstallConsent = ""
	t.Cleanup(func() { tuiInstallConsent = old })

	home := t.TempDir()
	runDir := filepath.Join(home, "sessions", "s1")
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "config", "scope.yaml"),
		[]byte("target: example.com\nin_scope:\n  - example.com\nrate_limit: 5\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Typed --yes alone: install hoga, persist NAHI.
	var out bytes.Buffer
	installed := 0
	if _, err := runInstallConsentFlow(
		[]string{"--yes", "--install-tools", "qsreplace,unfurl"}, runDir,
		strings.NewReader(""), &out, false,
		func(name string) error { installed++; return nil }, nil); err != nil {
		t.Fatal(err)
	}
	if installed != 2 {
		t.Fatalf("typed --yes installed=%d want 2\n%s", installed, out.String())
	}
	if saved, _ := loadSavedInstallConsent(runDir); saved != nil {
		t.Fatalf("typed --yes persisted consent (scripted must stay scripted): %+v", saved)
	}

	// 2. Card Yes (detached-child flag shape): persist hoga.
	out.Reset()
	installed = 0
	if _, err := runInstallConsentFlow(
		[]string{"--yes", "--install-consent", "yes", "--install-tools", "qsreplace,unfurl"}, runDir,
		strings.NewReader(""), &out, false,
		func(name string) error { installed++; return nil }, nil); err != nil {
		t.Fatal(err)
	}
	saved, savedPath := loadSavedInstallConsent(runDir)
	if saved == nil || saved.Decision != "card-yes" || len(saved.Tools) != 2 {
		t.Fatalf("card-yes not persisted: %+v path=%q\n%s", saved, savedPath, out.String())
	}
	if !strings.Contains(out.String(), "Yes saved") {
		t.Fatalf("save line missing:\n%s", out.String())
	}

	// 3. Dobara hunt, bina --yes/prompt: saved-consent apply.
	out.Reset()
	installed = 0
	rec, err := runInstallConsentFlow(
		[]string{"--install-tools", "qsreplace,unfurl"}, runDir,
		strings.NewReader(""), &out, false,
		func(name string) error { installed++; return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Decision != "saved-consent" || installed != 2 {
		t.Fatalf("re-hunt decision=%q installed=%d\n%s", rec.Decision, installed, out.String())
	}
	if !strings.Contains(out.String(), "saved consent applied") {
		t.Fatalf("saved-consent line missing:\n%s", out.String())
	}
}
