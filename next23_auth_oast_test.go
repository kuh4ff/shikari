package main

// NEXT23 Lane B unit pins (fresh-HOME user-as-self journey):
//  1. CA consent prompt: the reject/degraded consequence is
//     the cost of SKIPPING, stated as such -- never reading
//     as if installing causes it.
//  2. Plain wizard single consent: Yes at "install CA trust
//     now?" installs without a second typed-INSTALL demand.

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

func TestNext23CAWizardYesSingleConsentAndSkipWording(t *testing.T) {
	home := t.TempDir()
	oldStatus, oldInstall := caTrustStatus, caPlatformInstall
	defer func() { caTrustStatus, caPlatformInstall = oldStatus, oldInstall }()
	calls := 0
	caTrustStatus = func(info caInfo) (bool, bool, string) {
		calls++
		if calls <= 2 { // wizard check + caInstall pre-check
			return false, true, "stub: not trusted"
		}
		return true, true, "stub: trusted"
	}
	installed := 0
	caPlatformInstall = func(info caInfo) error { installed++; return nil }

	var out bytes.Buffer
	sio := &setupIO{
		in:          bufio.NewReader(strings.NewReader("y\n")),
		out:         &out,
		interactive: true,
	}
	sig := setupStepCA(home, setupOpts{}, sio)
	if sig.Status != "PASS" {
		t.Fatalf("wizard Yes must install + PASS, got %s: %s (out: %s)", sig.Status, sig.Detail, out.String())
	}
	if installed != 1 {
		t.Fatalf("platform install ran %d times, want 1", installed)
	}
	text := out.String()
	if !strings.Contains(text, "If you skip: browser rejects") {
		t.Fatalf("consent prompt must name skip consequence: %q", text)
	}
	if strings.Contains(text, "type INSTALL") {
		t.Fatalf("double consent after Yes: %q", text)
	}
	if strings.HasPrefix(caConsequence, "consequence:") {
		t.Fatalf("caConsequence must be a bare clause for skip framing: %q", caConsequence)
	}
}

func TestNext23CAWizardNoLeavesUntrustedNamed(t *testing.T) {
	home := t.TempDir()
	oldStatus, oldInstall := caTrustStatus, caPlatformInstall
	defer func() { caTrustStatus, caPlatformInstall = oldStatus, oldInstall }()
	caTrustStatus = func(info caInfo) (bool, bool, string) {
		return false, true, "stub: not trusted"
	}
	installed := 0
	caPlatformInstall = func(info caInfo) error { installed++; return nil }

	var out bytes.Buffer
	sio := &setupIO{
		in:          bufio.NewReader(strings.NewReader("n\n")),
		out:         &out,
		interactive: true,
	}
	sig := setupStepCA(home, setupOpts{}, sio)
	if installed != 0 {
		t.Fatalf("No must install nothing, ran %d", installed)
	}
	if sig.Status != "WARN" || !strings.Contains(sig.Detail, "NOT trusted") {
		t.Fatalf("No must end WARN named untrusted, got %s: %s", sig.Status, sig.Detail)
	}
	if sig.Fix == "" || !strings.Contains(sig.Fix, "ca install") {
		t.Fatalf("WARN must carry exact fix, got %q", sig.Fix)
	}
}
