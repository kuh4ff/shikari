package main

// NEXT23 Lane A install pins: doctor noskip fresh-home honesty
// + PATH guidance check names an installed tool.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/tools"
)

// Fresh user, no hunt yet: doctor noskip must not PASS
// "nothing installable is missing" while the catalog is
// mostly missing (live NEXT23: 117 missing, noskip PASS).
func TestDoctorNoSkipFreshHomeNext23(t *testing.T) {
	home := t.TempDir()
	bundled := t.TempDir() // empty: nothing installed
	t.Setenv(tools.BundledDirEnv, bundled)
	t.Setenv("PATH", t.TempDir()) // no system tools resolve
	c := doctorNoSkipCheck(home)
	if c.Status == "PASS" && strings.Contains(c.Detail, "nothing installable is missing") {
		t.Fatalf("fresh-home noskip false PASS: %+v", c)
	}
	if !strings.Contains(c.Detail, "no hunt yet") {
		t.Errorf("detail %q, want no-hunt-yet named", c.Detail)
	}
	if !strings.Contains(c.Detail, "missing") {
		t.Errorf("detail %q, want catalog missing count", c.Detail)
	}
	if c.Status != "WARN" {
		t.Errorf("status %q, want WARN (catalog missing, hermetic PATH)", c.Status)
	}
	if c.Fix == "" {
		t.Error("WARN without fix raasta")
	}
}

// PATH guidance check: ffuf absent -> must not say `ffuf -V`.
func TestToolsPathGuidanceCheckNext23(t *testing.T) {
	bundled := t.TempDir()
	t.Setenv(tools.BundledDirEnv, bundled)
	t.Setenv("PATH", "/usr/bin:/bin") // bundled not on PATH

	g := toolsPathGuidance()
	if strings.Contains(g, "ffuf -V") {
		t.Errorf("empty bundled dir guidance still checks ffuf: %q", g)
	}
	if !strings.Contains(g, "no tools installed yet") {
		t.Errorf("empty bundled dir guidance %q, want named empty", g)
	}

	// One installed tool, not ffuf: check names that tool.
	if err := os.WriteFile(filepath.Join(bundled, "qsreplace"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	g = toolsPathGuidance()
	if strings.Contains(g, "ffuf -V") {
		t.Errorf("qsreplace-only guidance still checks ffuf: %q", g)
	}
	if !strings.Contains(g, "command -v qsreplace") {
		t.Errorf("guidance %q, want command -v qsreplace", g)
	}

	// ffuf installed: familiar check returns.
	if err := os.WriteFile(filepath.Join(bundled, "ffuf"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if g = toolsPathGuidance(); !strings.Contains(g, "ffuf -V") {
		t.Errorf("ffuf-present guidance %q, want ffuf -V", g)
	}

	// Already on PATH: no guidance.
	t.Setenv("PATH", bundled+":/usr/bin:/bin")
	if g = toolsPathGuidance(); g != "" {
		t.Errorf("on-PATH guidance %q, want empty", g)
	}
}
