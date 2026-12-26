package main

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"shikari/core/keys"
)

// NEXT24 Lane B: report API-keys preflight rows are a phase
// subset (hunt 0/2) while doctor/setup count stored keys
// against the full registry (0 of 14). The report section
// must name the registry denominator so both true numbers
// read consistently across doctor/setup/report.
func TestNext24ReportKeysRegistryDenominator(t *testing.T) {
	ks := keysSummary{Recorded: true,
		Lines:    []string{"keys 0/2 ok (hunt preflight), 2 missing/not-ok"},
		Affected: []string{"nuclei (degraded, ProjectDiscovery Cloud (PDCP) missing)"}}
	md := ks.sectionMD()
	want := fmt.Sprintf("Registry total: %d identities", len(keys.Registry))
	if !strings.Contains(md, want) {
		t.Fatalf("report keys section missing %q:\n%s", want, md)
	}
	if !strings.Contains(md, "keys 0/2 ok (hunt preflight)") {
		t.Fatalf("preflight subset line lost:\n%s", md)
	}
	if !strings.Contains(md, "subset") || !strings.Contains(md, "shikari keys list") {
		t.Fatalf("denominator explanation incomplete:\n%s", md)
	}
	empty := keysSummary{}.sectionMD()
	if !strings.Contains(empty, want) || !strings.Contains(empty, "not-recorded") {
		t.Fatalf("not-recorded branch missing registry denominator:\n%s", empty)
	}
}

// NEXT24: TUI CA subprocess hang -- exec cmd must pin real
// terminal files so bubbletea cannot substitute its wrapped
// input reader (pipe-copy goroutine Wait never returns).
func TestNext24SetupExecCmdPinsTerminalFiles(t *testing.T) {
	cmd := setupExecCmd("shikari", []string{"ca", "install", "--confirm"}, "/tmp/home")
	if cmd.Stdin != os.Stdin || cmd.Stdout != os.Stdout || cmd.Stderr != os.Stderr {
		t.Fatalf("setup exec stdio not pinned to terminal files: stdin=%T stdout=%T stderr=%T",
			cmd.Stdin, cmd.Stdout, cmd.Stderr)
	}
	found := false
	for _, e := range cmd.Env {
		if e == "SHIKARI_HOME=/tmp/home" {
			found = true
		}
	}
	if !found {
		t.Fatalf("SHIKARI_HOME not passed to subprocess")
	}
}
